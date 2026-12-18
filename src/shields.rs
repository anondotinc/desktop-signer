//! Public RAILGUN and Anon gateway v3 calldata. A route is identified by the
//! exact deployment and the selector. All dynamic tails must consume the ABI
//! in canonical order, without aliases, gaps, hidden data or trailing words.
mod submission;

use crate::Result;
use anon_railgun::display::{checksum, metadata, quantity, Section};
use ruint::aliases::U256;
use serde_json::Value;
use zeroize::Zeroizing;

type Address = [u8; 20];
type Word = [u8; 32];
const ZERO: Address = [0; 20];
const BAD_ABI: &str = "Noncanonical or incomplete RAILGUN calldata.";
const SHIELD: [u8; 4] = [0x04, 0x4a, 0x40, 0xc3];
const SHIELD_FEE: [u8; 4] = [0x0d, 0xb0, 0xd0, 0x48];
const TRANSACT: [u8; 4] = [0xd8, 0xae, 0x13, 0x6a];
const UNSHIELD: [u8; 4] = [0xba, 0xd8, 0x56, 0x40];
const GATEWAY: Address = [
    0xb2, 0x50, 0x58, 0xcc, 0xb4, 0x5e, 0x0c, 0xd7, 0xd5, 0x88, 0xe1, 0x8e, 0x23, 0xa1, 0xe0, 0x2b,
    0x85, 0xf5, 0x9f, 0x54,
];
const POOL_FEE: u16 = 25;
const GATEWAY_FEE: u16 = 13;

struct Deployment {
    proxy: Address,
    wrapper: Address,
    coin: &'static str,
    wrapped: &'static str,
}

impl Deployment {
    // Supported public and adapter contracts for this network.
    fn for_chain(chain: u64) -> Option<Self> {
        let (proxy, wrapper, coin, wrapped) = match chain {
            1 => (
                "fa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9",
                "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
                "ETH",
                "WETH",
            ),
            56 => (
                "590162bf4b50f6576a459b75309ee21d92178a10",
                "bb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c",
                "BNB",
                "WBNB",
            ),
            137 => (
                "19b620929f97b7b990801496c3b361ca5def8c71",
                "0d500b1d8e8ef31e21c99d1db9a6444d3adf1270",
                "POL",
                "WPOL",
            ),
            8453 => (
                "0047d1f97674614189e80566575fb615788acf25",
                "4200000000000000000000000000000000000006",
                "ETH",
                "WETH",
            ),
            42161 => (
                "fa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9",
                "82af49447d8a07e3bd95bd0d56f35241523fbab1",
                "ETH",
                "WETH",
            ),
            _ => return None,
        };
        Some(Self {
            proxy: hex::decode(proxy).ok()?.try_into().ok()?,
            wrapper: hex::decode(wrapper).ok()?.try_into().ok()?,
            coin,
            wrapped,
        })
    }
    fn token(&self, chain: u64, token: &Address) -> Option<(&'static str, usize)> {
        if *token == self.wrapper {
            Some((self.wrapped, 18))
        } else {
            metadata(chain, &checksum(token))
        }
    }
}

pub(crate) struct Shield {
    recipient: String,
    randoms: Zeroizing<Vec<[u8; 16]>>,
}

impl Shield {
    pub(crate) fn parse(p: &Value) -> Result<Self> {
        const BAD: &str = "Expected a private shield recipient and one 16-byte random per note.";
        if p.as_object().ok_or(BAD)?.len() != 2 {
            return Err(BAD);
        }
        let recipient = p["recipient0zk"].as_str().ok_or(BAD)?;
        let values = p["randoms"].as_array().ok_or(BAD)?;
        if recipient.len() != 127 || !(1..=4).contains(&values.len()) {
            return Err(BAD);
        }
        let mut randoms = Zeroizing::new(Vec::with_capacity(values.len()));
        for item in values {
            let mut random = [0; 16];
            let s = item
                .as_str()
                .and_then(|s| s.strip_prefix("0x"))
                .ok_or(BAD)?;
            hex::decode_to_slice(s, &mut random).map_err(|_| BAD)?;
            randoms.push(random);
        }
        Ok(Self {
            recipient: recipient.to_string(),
            randoms,
        })
    }
}

pub(crate) fn review(
    chain: u64,
    to: &Address,
    value: U256,
    data: &[u8],
    shield: Option<&Shield>,
    private: Option<&anon_railgun::Wallet>,
) -> Option<Result<Section>> {
    let deployment = Deployment::for_chain(chain)?;
    let gateway = *to == GATEWAY;
    if !gateway && *to != deployment.proxy {
        return None;
    }
    Some((|| {
        let (selector, payload) = data.split_first_chunk::<4>().ok_or(BAD_ABI)?;
        let (words, tail) = payload.as_chunks::<32>();
        if !tail.is_empty() {
            return Err(BAD_ABI);
        }
        let mut abi = Cursor { words, pos: 0 };
        let mut card = match *selector {
            SHIELD | SHIELD_FEE if *selector == SHIELD || gateway => {
                let funding = Funding {
                    chain,
                    deployment: &deployment,
                    gateway,
                    with_fee: *selector == SHIELD_FEE,
                    value,
                };
                funding.shield(&mut abi, shield, private)?
            }
            TRANSACT | UNSHIELD if gateway == (*selector == UNSHIELD) => {
                if shield.is_some() || !value.is_zero() {
                    return Err("Private proof submission cannot attach funds or shield inputs.");
                }
                submission::review(&mut abi, chain, &deployment, gateway)?
            }
            _ => return Err("Unsupported method for this RAILGUN deployment."),
        };
        if abi.pos != words.len() {
            return Err(BAD_ABI);
        }
        card.rows.push(("Contract", checksum(to)));
        Ok(card)
    })())
}

fn fee(amount: u128, bp: u16) -> u128 {
    // At most eight uint120 amounts. Dividing the high part first keeps
    // aggregate fee arithmetic exact even at the upper bound.
    let bp = u128::from(bp);
    (amount / 10_000) * bp + (amount % 10_000) * bp / 10_000
}

struct Integrator {
    bp: u16,
    address: Address,
}
impl Integrator {
    fn parse(abi: &mut Cursor) -> Result<Self> {
        let bp = abi.small(2)? as u16;
        let address = abi.address()?;
        if bp > 40 || (bp == 0) != (address == ZERO) || address == GATEWAY {
            return Err("Invalid gateway integrator fee or recipient.");
        }
        Ok(Self { bp, address })
    }
    fn rows(&self, card: &mut Section) {
        if self.bp != 0 {
            card.rows
                .push(("Integrator fee", format!("0.{:02}%", self.bp)));
            card.rows.push(("Integrator", checksum(&self.address)));
        }
    }
}

struct Funding<'a> {
    chain: u64,
    deployment: &'a Deployment,
    gateway: bool,
    with_fee: bool,
    value: U256,
}

impl Funding<'_> {
    fn shield(
        &self,
        abi: &mut Cursor,
        shield: Option<&Shield>,
        private: Option<&anon_railgun::Wallet>,
    ) -> Result<Section> {
        abi.offset(if self.with_fee { 3 } else { 1 })?;
        let integrator = if self.with_fee {
            Integrator::parse(abi)?
        } else {
            Integrator {
                bp: 0,
                address: ZERO,
            }
        };
        let count = abi.count(1, 4)?;
        if shield.is_some_and(|s| s.randoms.len() != count) {
            return Err("Shield note count does not match the recipient data.");
        }
        let local = private.map(anon_railgun::Wallet::address);
        let recipient = shield
            .map(|s| s.recipient.clone())
            .or_else(|| local.clone())
            .ok_or("A shield requires a verified recipient or a local private account.")?;
        let mut external = false;
        let mut card = Section {
            title: "Shield",
            rows: vec![
                (
                    "Route",
                    if self.gateway {
                        "Anon gateway v3"
                    } else {
                        "RAILGUN V2"
                    }
                    .into(),
                ),
                ("Private recipient", recipient.clone()),
                (
                    "Fees",
                    if self.gateway {
                        "Anon 0.13% + RAILGUN 0.25%"
                    } else {
                        "RAILGUN 0.25%"
                    }
                    .into(),
                ),
            ],
            details: vec![(
                "Call",
                if self.with_fee {
                    "shieldWithFee"
                } else {
                    "shield"
                }
                .into(),
            )],
            ..Default::default()
        };
        integrator.rows(&mut card);
        let mut native_seen = false;
        for index in 0..count {
            let npk = abi.word()?;
            if npk == [0; 32] {
                return Err("Empty shield note.");
            }
            if let Some(s) = shield {
                let random = s.randoms[index];
                if npk != anon_railgun::shield_npk(&recipient, self.chain, random)? {
                    return Err("Shield note does not match the private recipient.");
                }
                // Even a network-specific form of the local address must
                // satisfy ciphertext recovery for the local spending account.
                external = match local.as_ref() {
                    Some(addr) => npk != anon_railgun::shield_npk(addr, self.chain, random)?,
                    None => true,
                };
            }
            abi.zero()?; // ERC-20
            let token = abi.address()?;
            abi.zero()?; // tokenSubID
            let value = abi.uint120()?;
            let ciphertext = abi.take(3)?;
            let key = abi.word()?;
            if key == [0; 32] || ciphertext.iter().all(|word| *word == [0; 32]) {
                return Err("Shield note is missing its encrypted delivery data.");
            }
            if !external {
                private
                    .ok_or("No local private recipient.")?
                    .verify_shield(
                        &key,
                        ciphertext.as_flattened().try_into().map_err(|_| BAD_ABI)?,
                        &npk,
                    )?;
            }
            let native = token == ZERO;
            let (address, gross) = if native {
                if !self.gateway
                    || native_seen
                    || self.value.is_zero()
                    || self.value.bit_len() > 120
                    || (value != 0 && U256::from(value) != self.value)
                {
                    return Err("Native shield leg does not match the attached value.");
                }
                native_seen = true;
                (self.deployment.wrapper, self.value.to::<u128>())
            } else {
                if !self.gateway && value == 0 {
                    return Err("Direct shield requires a nonzero amount.");
                }
                (token, value)
            };
            let meta = self.deployment.token(self.chain, &address);
            let input = if native {
                Some((self.deployment.coin, 18))
            } else {
                meta
            };
            let amount = if gross == 0 {
                card.notices.push("The gateway can take this token's entire balance at execution. The amount has no fixed limit.");
                format!(
                    "All {}",
                    input.map_or("units of this token", |(name, _)| name)
                )
            } else {
                quantity(gross, input)
            };
            if count == 1 {
                card.amount = Some(amount.clone());
                card.asset = input.map(|(name, _)| name);
            }
            card.rows.push(("Shield", amount));
            card.rows.push((
                if native {
                    "Wrapped token"
                } else {
                    "Token contract"
                },
                checksum(&address),
            ));
            if meta.is_none() {
                card.notices
                    .push("Unknown token. Verify the full contract and base units.");
            }
            if gross != 0 {
                let gateway_fee = if self.gateway {
                    fee(gross, GATEWAY_FEE) + fee(gross, integrator.bp)
                } else {
                    0
                };
                let pool_input = gross - gateway_fee;
                let net = pool_input - fee(pool_input, POOL_FEE);
                card.rows.push(("Estimated arrival", quantity(net, meta)));
                card.details
                    .push(("Gross amount", format!("{gross} base units")));
            }
            card.details
                .push(("Note public key", format!("0x{}", hex::encode(npk))));
        }
        if !self.value.is_zero() && !native_seen {
            return Err("Attached funds without a native shield leg.");
        }
        if external {
            card.notices.push("The note key matches the recipient. Encrypted delivery cannot be verified for another wallet.");
        } else {
            card.rows
                .push(("Delivery", "Verified for this wallet".into()));
        }
        Ok(card)
    }
}

// No caller-supplied offset is used for indexing. Dynamic offsets must
// equal the cursor at which their canonical ABI tail begins.
struct Cursor<'a> {
    words: &'a [Word],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [Word]> {
        let end = self.pos.checked_add(n).ok_or(BAD_ABI)?;
        let out = self.words.get(self.pos..end).ok_or(BAD_ABI)?;
        self.pos = end;
        Ok(out)
    }
    fn word(&mut self) -> Result<Word> {
        Ok(self.take(1)?[0])
    }
    fn zero(&mut self) -> Result<()> {
        if self.word()? != [0; 32] {
            return Err(BAD_ABI);
        }
        Ok(())
    }
    fn address(&mut self) -> Result<Address> {
        let w = self.word()?;
        if w[..12] != [0; 12] {
            return Err(BAD_ABI);
        }
        w[12..].try_into().map_err(|_| BAD_ABI)
    }
    fn uint120(&mut self) -> Result<u128> {
        let w = self.word()?;
        if w[..17] != [0; 17] {
            return Err(BAD_ABI);
        }
        Ok(u128::from_be_bytes(
            w[16..].try_into().map_err(|_| BAD_ABI)?,
        ))
    }
    fn small(&mut self, bytes: usize) -> Result<usize> {
        let w = self.word()?;
        if w[..32 - bytes].iter().any(|&x| x != 0) {
            return Err(BAD_ABI);
        }
        Ok(u32::from_be_bytes(w[28..].try_into().map_err(|_| BAD_ABI)?) as usize)
    }
    fn count(&mut self, min: usize, max: usize) -> Result<usize> {
        let n = self.small(4)?;
        if !(min..=max).contains(&n) {
            return Err(BAD_ABI);
        }
        Ok(n)
    }
    fn offset(&mut self, words: usize) -> Result<()> {
        if self.small(4)? != words * 32 {
            return Err(BAD_ABI);
        }
        Ok(())
    }
}
