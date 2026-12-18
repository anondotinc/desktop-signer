//! Structural V2 proof submission review. Authorization here is the public
//! account's gas payment. SNARK validity and private outputs stay unverified.
use super::*;
use std::collections::HashSet;

const FIELD: Word = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];
const REGISTRY: Address = [
    0x68, 0xc4, 0x6f, 0x36, 0x0d, 0x27, 0x67, 0x1b, 0x43, 0x4a, 0x81, 0xb3, 0xc4, 0x96, 0xfd, 0x1d,
    0x74, 0x94, 0x69, 0xcf,
];

fn field(w: &Word) -> Result<()> {
    if *w == [0; 32] || *w >= FIELD {
        return Err("Noncanonical RAILGUN field element.");
    }
    Ok(())
}

impl Cursor<'_> {
    fn tail(&self, base: usize, offset: &Word) -> Result<()> {
        if U256::from_be_bytes(*offset) != U256::from((self.pos - base) * 32) {
            return Err(BAD_ABI);
        }
        Ok(())
    }
    fn bytes_tail(&mut self) -> Result<()> {
        let n = self.small(4)?;
        let words = self.take(n.div_ceil(32))?;
        if words.as_flattened()[n..].iter().any(|&b| b != 0) {
            return Err(BAD_ABI);
        }
        Ok(())
    }
    fn ciphertexts(&mut self, count: usize) -> Result<()> {
        self.count(count, count)?;
        let start = self.pos;
        let offsets = self.take(count)?;
        for offset in offsets {
            self.tail(start, offset)?;
            let head = self.pos;
            self.take(6)?; // four ciphertext words and two blinded keys
            self.offset(8)?;
            let memo = self.word()?;
            self.bytes_tail()?; // annotation
            self.tail(head, &memo)?;
            self.bytes_tail()?;
        }
        Ok(())
    }
}

struct Payout {
    token: Address,
    to: Address,
    gross: u128,
    after_pool: u128,
}
struct Proof {
    nullifiers: Vec<Word>,
    adapt: Word,
    payout: Option<Payout>,
}

fn proof(abi: &mut Cursor, chain: u64, gateway: bool) -> Result<Proof> {
    let base = abi.pos;
    abi.take(8)?; // SNARK a,b,c coordinates. The pool verifies them.
    field(&abi.word()?)?;
    abi.offset(17)?;
    let commitment_offset = abi.word()?;
    let bound_offset = abi.word()?;
    let to = abi.address()?; // unshield npk is a zero-extended public address
    abi.zero()?; // ERC-20
    let token = abi.address()?;
    abi.zero()?; // tokenSubID
    let gross = abi.uint120()?;

    let n = abi.count(1, 32)?;
    let nullifiers = abi.take(n)?.to_vec();
    for w in &nullifiers {
        field(w)?
    }
    abi.tail(base, &commitment_offset)?;
    let m = abi.count(1, 32)?;
    let commitments = abi.take(m)?;
    for w in commitments {
        field(w)?
    }

    abi.tail(base, &bound_offset)?;
    abi.small(2)?; // tree number
    if abi.word()?[..23] != [0; 23] {
        return Err(BAD_ABI);
    } // uint72 minimum gas price
    let unshield = abi.count(0, 1)?; // direct and normal only
    if U256::from_be_bytes(abi.word()?) != U256::from(chain) {
        return Err("Wrong proof chain.");
    }
    let target = abi.address()?;
    let adapt = abi.word()?;
    if (gateway && target != GATEWAY) || (!gateway && (target != ZERO || adapt != [0; 32])) {
        return Err("Unexpected proof adapter.");
    }
    abi.offset(7)?;
    abi.ciphertexts(m - unshield)?;
    let payout = if unshield == 0 {
        if to != ZERO || token != ZERO || gross != 0 {
            return Err("Unexpected unshield preimage.");
        }
        None
    } else {
        if to == ZERO || token == ZERO || gross == 0 || (gateway && to != GATEWAY) {
            return Err("Invalid public withdrawal.");
        }
        if anon_railgun::unshield_commitment(&to, &token, gross)? != commitments[m - 1] {
            return Err("Withdrawal does not match the proof commitment.");
        }
        Some(Payout {
            token,
            to,
            gross,
            after_pool: gross - fee(gross, POOL_FEE),
        })
    };
    Ok(Proof {
        nullifiers,
        adapt,
        payout,
    })
}

struct Gateway {
    recipient: Address,
    integrator: Integrator,
    unwrap: bool,
}
fn instructions(abi: &mut Cursor, chain: u64, proofs: &[Proof]) -> Result<Gateway> {
    let recipient = abi.address()?;
    if [ZERO, GATEWAY, REGISTRY].contains(&recipient) {
        return Err("Invalid gateway payout address.");
    }
    let integrator = Integrator::parse(abi)?;
    let unwrap = abi.count(0, 1)? == 1;
    abi.zero()?; // unwrapERC1155=false
    abi.offset(6)?;
    abi.zero()?; // empty erc1155RecipientData
    let nullifiers = proofs
        .iter()
        .map(|p| p.nullifiers.clone())
        .collect::<Vec<_>>();
    let expected = anon_railgun::gateway_hash(
        chain,
        &nullifiers,
        &recipient,
        integrator.bp,
        &integrator.address,
        unwrap,
    );
    if proofs.iter().any(|p| p.adapt != expected) {
        return Err("Gateway payout is not bound to every proof.");
    }
    Ok(Gateway {
        recipient,
        integrator,
        unwrap,
    })
}

pub(super) fn review(
    abi: &mut Cursor,
    chain: u64,
    deployment: &Deployment,
    gateway: bool,
) -> Result<Section> {
    abi.offset(if gateway { 2 } else { 1 })?;
    let data_offset = if gateway { Some(abi.word()?) } else { None };
    let count = abi.count(1, 8)?;
    let base = abi.pos;
    let offsets = abi.take(count)?;
    let mut proofs = Vec::with_capacity(count);
    let mut seen = HashSet::new();
    for offset in offsets {
        abi.tail(base, offset)?;
        let p = proof(abi, chain, gateway)?;
        if p.nullifiers.iter().any(|nf| !seen.insert(*nf)) {
            return Err("Duplicate proof nullifier.");
        }
        proofs.push(p);
    }
    let mut card = Section {
        title: if gateway { "Submit gateway unshield" } else { "Submit private proof" },
        rows: vec![
            ("Route", if gateway { "Anon gateway v3" } else { "RAILGUN V2" }.into()),
            ("Proof groups", count.to_string()),
            ("Public account pays", "Network fee only".into()),
        ],
        notices: vec![
            "The signer checks submission fields. It cannot verify the proof, private recipients or prior approvals offline.",
        ],
        details: vec![("Call", if gateway { "unshield" } else { "transact" }.into())],
        ..Default::default()
    };
    let route = if let Some(offset) = data_offset {
        abi.tail(0, &offset)?;
        let route = instructions(abi, chain, &proofs)?;
        card.rows
            .push(("Public recipient", checksum(&route.recipient)));
        card.rows
            .push(("Fees", "RAILGUN 0.25% + Anon 0.13%".into()));
        route.integrator.rows(&mut card);
        card.rows.push((
            "Unwrap native",
            if route.unwrap { "Yes" } else { "No" }.into(),
        ));
        card.details.push((
            "Bound instructions",
            format!("0x{}", hex::encode(proofs[0].adapt)),
        ));
        Some(route)
    } else {
        None
    };

    let mut payouts: Vec<Payout> = Vec::new();
    for mut item in proofs.into_iter().filter_map(|p| p.payout) {
        if let Some(route) = &route {
            // The pool deducts per note. The gateway applies its fees once
            // per token, after summing all those net amounts.
            item.to = route.recipient;
            if let Some(asset) = payouts.iter_mut().find(|other| other.token == item.token) {
                asset.gross += item.gross;
                asset.after_pool += item.after_pool;
                continue;
            }
        }
        payouts.push(item);
    }
    if gateway && payouts.is_empty() {
        return Err("Gateway submission has no withdrawal.");
    }
    for item in payouts {
        let meta = deployment.token(chain, &item.token);
        if meta.is_none() {
            card.notices
                .push("Unknown token. Check the contract and base units.");
        }
        card.rows.push(("Token contract", checksum(&item.token)));
        card.rows
            .push(("Gross withdrawal", quantity(item.gross, meta)));
        let mut payout_meta = meta;
        let mut net = item.after_pool;
        if let Some(route) = &route {
            net -= fee(item.after_pool, GATEWAY_FEE) + fee(item.after_pool, route.integrator.bp);
            if route.unwrap && item.token == deployment.wrapper {
                payout_meta = Some((deployment.coin, 18));
            }
        } else {
            card.rows.push(("Public recipient", checksum(&item.to)));
        }
        card.rows
            .push(("Estimated payout", quantity(net, payout_meta)));
    }
    Ok(card)
}
