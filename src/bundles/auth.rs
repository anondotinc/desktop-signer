//! EIP-7702 authorization and type 4 transaction support. Main-account policy
//! permits only the deployments listed here.
use super::*;
use crate::device::DeviceSpec;
use rlp::RlpStream;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    account: String,
    chain_id: u64,
    address: String,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Signed {
    chain_id: u64,
    address: String,
    nonce: String,
    r: String,
    s: String,
    y_parity: u8,
}

#[derive(Clone, Copy, PartialEq)]
enum Deployment {
    Primary,
    Alternate,
    Legacy,
    Testnet,
    Removal,
}

fn classify(chain: u64, target: &Address, device: bool) -> Result<Deployment> {
    let primary = deployment(chain, device)?;
    if *target == [0; 20] {
        return Ok(Deployment::Removal);
    }
    if *target == primary {
        return Ok(if chain == 11155111 {
            Deployment::Testnet
        } else {
            Deployment::Primary
        });
    }
    // The older deployments are for dedicated accounts only. They must never
    // qualify for the main account merely because their ABI matches.
    if device {
        let known = match (chain, hex::encode(target).as_str()) {
            (1, "1f74b4339990db761bc0168f20d294a3a141497e")
            | (56 | 137 | 42161, "a2bfd382c54bb33df6a13f21acd8770dc1e67d4d") => {
                Some(Deployment::Alternate)
            }
            (1, "2df3d82c06339387a4532c685daaf39a218cf56e")
            | (56 | 137 | 42161, "6fa84bc1587cc90978dc9535d4d38dc74fa4b522") => {
                Some(Deployment::Legacy)
            }
            _ => None,
        };
        if let Some(kind) = known {
            return Ok(kind);
        }
    }
    Err("This delegate is not listed for this account and network.")
}

pub(crate) struct Authorization {
    kind: Deployment,
    chain: u64,
    delegate: Address,
    nonce: u64,
}
impl Authorization {
    fn new(chain: u64, target: &str, nonce: &str, signer: &Wallet) -> Result<Self> {
        let delegate = address(target)?;
        let kind = classify(chain, &delegate, signer.device().is_some())?;
        let nonce = evm::decimal(nonce)?
            .try_into()
            .map_err(|_| "Authorization nonce too large.")?;
        if nonce == u64::MAX {
            return Err("Authorization nonce cannot be incremented.");
        }
        Ok(Self {
            kind,
            chain,
            delegate,
            nonce,
        })
    }
    fn preimage(&self) -> Vec<u8> {
        let mut stream = RlpStream::new_list(3);
        stream
            .append(&self.chain)
            .append(&self.delegate.as_slice())
            .append(&self.nonce);
        let mut payload = vec![5u8];
        payload.extend_from_slice(&stream.out());
        payload
    }
    fn section(&self, wallet: &Wallet, in_transaction: bool) -> Section {
        let remove = self.delegate == [0; 20];
        let mut card = Section {
            title: if remove {
                "Remove delegation"
            } else if let Some(spec) = wallet.device() {
                match spec.role() {
                    anon_railgun::display::AccountRole::Gas => "Delegate gas account",
                    anon_railgun::display::AccountRole::Stealth => "Delegate stealth account",
                }
            } else {
                "Delegate account"
            },
            account_role: wallet.device().map(DeviceSpec::role),
            rows: vec![
                ("Account", wallet.display_address()),
                ("Network", network_name(self.chain)),
                (
                    "Contract",
                    if remove {
                        "None".into()
                    } else {
                        "Railgun RelayAdapt7702".into()
                    },
                ),
                ("Delegate to", checksum(&self.delegate)),
                ("Authorization nonce", self.nonce.to_string()),
            ],
            details: vec![
                ("Standard", "EIP-7702".into()),
                (
                    "Authorization digest",
                    hex0x(&Keccak256::digest(self.preimage())),
                ),
            ],
            ..Default::default()
        };
        match self.kind {
            Deployment::Legacy => {
                card.rows
                    .push(("Deployment", "Legacy · Device accounts only".into()));
                card.notices.push("This older delegate has an execute method without a nonce. Its replay protection differs from the current deployment.");
                card.caution =
                    Some("I understand that this older delegate lacks the current execute nonce.");
            }
            Deployment::Alternate => {
                card.rows
                    .push(("Deployment", "Alternate · Device accounts only".into()));
                card.caution =
                    Some("I verified this alternate deployment for the selected device account.");
            }
            Deployment::Testnet => {
                card.notices.push("Sepolia test network. The SDK registry lists a different delegate. Verify the Ledger test deployment.");
                card.caution = Some("I checked the Sepolia test delegate.");
            }
            Deployment::Primary | Deployment::Removal => {}
        }
        card.notices.push(if remove {
            "This removes delegated code when processed. Existing token allowances stay in effect."
        } else {
            "The delegate can run code as your account and move assets. Delegation lasts until you change or remove it."
        });
        card.notices.push(if in_transaction {
            "Delegation changes can persist even when the transaction reverts."
        } else {
            "Anyone can submit this authorization while the nonce remains valid. The file deadline does not revoke it."
        });
        card
    }
    pub(super) fn sign(self, key: &SigningKey) -> Result<Value> {
        let (sig, v) = evm::sign(key, &self.preimage())?;
        Ok(json!({"authorization":{
            "chainId":self.chain,"address":checksum(&self.delegate),"nonce":self.nonce.to_string(),
            "yParity":v,"r":hex0x(&sig[..32]),"s":hex0x(&sig[32..])
        }}))
    }
}

pub(super) fn review(wallet: &Wallet, p: &Value) -> Result<(Approval, Vec<Section>)> {
    let req = Request::deserialize(p).map_err(|_| "Invalid EIP-7702 authorization fields.")?;
    if !wallet.matches_address(&req.account) {
        return Err("Wrong delegation account.");
    }
    let a = Authorization::new(req.chain_id, &req.address, &req.nonce, wallet)?;
    let card = a.section(wallet, false);
    Ok((Approval::Authorization(a), vec![card]))
}

/// Explicit local signing and imported signatures have disjoint wire formats.
/// Dropping signature bytes must never silently request a new signature.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Local {
    chain_id: u64,
    address: String,
    nonce: String,
    authority: String,
    sign: bool,
}

struct Tuple {
    auth: Authorization,
    authority: Address,
    device: Option<DeviceSpec>,
    signature: Option<([u8; 64], u8)>,
}

/// Ledger SIGN_TX permits up to two distinct device authorities, or exactly
/// one self-authorization in a main-account review. An absent list means type 2.
#[derive(Default)]
pub(crate) struct AuthList(Vec<Tuple>);

impl AuthList {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn pending(&self) -> bool {
        self.0.iter().any(|t| t.signature.is_none())
    }
    pub(crate) fn links_accounts(&self, wallet: &Wallet) -> bool {
        self.0
            .iter()
            .any(|t| !wallet.matches_address(&checksum(&t.authority)))
    }
    pub(super) fn bundle_delegate(
        &self,
        target: &Address,
        execute: bool,
    ) -> Result<Option<Address>> {
        let Some(item) = self.0.iter().find(|t| &t.authority == target) else {
            return Ok(None);
        };
        match item.auth.kind {
            Deployment::Removal => {
                Err("The bundle account cannot remove its code in this transaction.")
            }
            Deployment::Legacy if execute => {
                Err("Legacy delegates cannot execute this nonce-bound fee bundle.")
            }
            _ => Ok(Some(item.auth.delegate)),
        }
    }
    pub(crate) fn review(
        wallet: &Wallet,
        raw: Option<&Value>,
        chain: u64,
        nonce: u64,
    ) -> Result<(Self, Vec<Section>)> {
        let Some(raw) = raw else {
            return Ok((Self::default(), Vec::new()));
        };
        let entries = raw.as_array().ok_or("Expected an authorization list.")?;
        if !(1..=2).contains(&entries.len()) || (wallet.device().is_none() && entries.len() != 1) {
            return Err("Expected one main account or one to two distinct device accounts.");
        }
        let mut list = Self::default();
        let mut cards = Vec::with_capacity(entries.len());
        for (i, raw) in entries.iter().enumerate() {
            let mut entry = raw.clone();
            let fields = entry
                .as_object_mut()
                .ok_or("Expected an authorization object.")?;
            let device = fields
                .remove("device")
                .map(DeviceSpec::try_from)
                .transpose()?;
            if device.is_some() && wallet.device().is_none() {
                return Err("A main account can only authorize itself.");
            }
            let sibling = device.map(|spec| wallet.device_account(spec)).transpose()?;
            let signer = sibling.as_ref().unwrap_or(wallet);
            let authority = address(&signer.address())?;
            if list.0.iter().any(|t| t.authority == authority) {
                return Err("An account can occur only once in an authorization list.");
            }
            let (auth, signature) = if entry.get("sign").is_some() {
                let local =
                    Local::deserialize(entry).map_err(|_| "Invalid local authorization.")?;
                if !local.sign || !signer.matches_address(&local.authority) {
                    return Err("The local authority must match the selected account.");
                }
                (
                    Authorization::new(local.chain_id, &local.address, &local.nonce, signer)?,
                    None,
                )
            } else {
                let signed =
                    Signed::deserialize(entry).map_err(|_| "Invalid signed authorization.")?;
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(&fixed::<32>(&signed.r)?);
                sig[32..].copy_from_slice(&fixed::<32>(&signed.s)?);
                let auth =
                    Authorization::new(signed.chain_id, &signed.address, &signed.nonce, signer)?;
                check_signature(signer, &auth.preimage(), &sig, signed.y_parity)?;
                (auth, Some((sig, signed.y_parity)))
            };
            let is_sender = wallet.matches_address(&signer.address());
            if auth.chain != chain || (is_sender && nonce.checked_add(1) != Some(auth.nonce)) {
                return Err("Authorizations must use the transaction chain. The sender needs its transaction nonce plus one.");
            }
            let mut card = auth.section(signer, true);
            if let Some(spec) = signer.device() {
                card.rows.insert(
                    0,
                    ("Authorization", format!("{} of {}", i + 1, entries.len())),
                );
                card.rows.insert(
                    1,
                    (
                        "Role",
                        if is_sender {
                            "Transaction sender"
                        } else {
                            "Sponsored account"
                        }
                        .into(),
                    ),
                );
                super::show_device(&mut card, spec, chain);
            }
            if signature.is_none() {
                card.rows.push(("Signature", "Sign on approval".into()));
                card.notices.push("Each new authorization can be submitted separately from this transaction while its nonce is valid.");
            } else if signer.device().is_some() {
                card.rows
                    .push(("Signature", "Already signed and verified".into()));
            }
            list.0.push(Tuple {
                auth,
                authority,
                device,
                signature,
            });
            cards.push(card);
        }
        Ok((list, cards))
    }
    /// Sign only after the final confirmation. Re-derive each key from the
    /// unlocked vault and require the same authority that the user reviewed.
    pub(crate) fn complete(&mut self, wallet: &Wallet) -> Result<()> {
        for t in &mut self.0 {
            if t.signature.is_some() {
                continue;
            }
            let sibling = t
                .device
                .map(|spec| wallet.device_account(spec))
                .transpose()?;
            let signer = sibling.as_ref().unwrap_or(wallet);
            if !signer.matches_address(&checksum(&t.authority)) {
                return Err("Authorization account changed. Start a fresh review.");
            }
            t.signature = Some(evm::sign(&signer.evm, &t.auth.preimage())?);
        }
        Ok(())
    }
    pub(crate) fn append(&self, stream: &mut RlpStream) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        stream.begin_list(self.len());
        for t in &self.0 {
            let (signature, parity) = t.signature.as_ref().ok_or("Unsigned authorization.")?;
            stream
                .begin_list(6)
                .append(&t.auth.chain)
                .append(&t.auth.delegate.as_slice())
                .append(&t.auth.nonce)
                .append(parity);
            for n in signature.chunks_exact(32) {
                let start = n.iter().position(|b| *b != 0).unwrap_or(n.len());
                stream.append(&&n[start..]);
            }
        }
        Ok(())
    }
}
