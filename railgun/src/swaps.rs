//! SwapAdapt v3. Rebuild the ABI preimage of a single party's order and
//! nullifiers. Accept only a complete one-to-one match of its outgoing notes.
//! The order must bind the reviewed outgoing notes.
use crate::{
    display::{self, checksum, metadata, quantity, Section},
    hex0x,
    keys::{be, poseidon},
    review::{field, fixed, number, Destination, Payment},
    Result, Wallet,
};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

type Word = [u8; 32];
const ADAPTER: [u8; 20] = [
    0x3c, 0xd1, 0x21, 0x26, 0x56, 0x75, 0x24, 0x11, 0x27, 0xaa, 0x25, 0x22, 0xe3, 0xc4, 0x49, 0xd2,
    0x9a, 0x45, 0x96, 0x48,
];
const INVALID: &str = "Invalid SwapAdapt v3 order.";
const MISMATCH: &str = "Swap outputs do not match the order.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    SideA,
    SideB,
    Maker,
    Taker,
}

impl Kind {
    fn shielded(self) -> bool {
        matches!(self, Self::SideA | Self::SideB)
    }
    fn side(self) -> &'static str {
        match self {
            Self::SideA => "sideA",
            Self::SideB => "sideB",
            Self::Maker => "maker",
            Self::Taker => "taker",
        }
    }
}

fn fields(v: &Value, names: &[&str]) -> Result<()> {
    if v.as_object()
        .is_some_and(|obj| obj.len() == names.len() && names.iter().all(|k| obj.contains_key(*k)))
    {
        Ok(())
    } else {
        Err(INVALID)
    }
}
fn bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    fixed(v.as_str().ok_or(INVALID)?)
}
fn amount(v: &Value) -> Result<u128> {
    let n = number(v.as_str().ok_or(INVALID)?)?;
    if n == 0 || n >= 1u128 << 120 {
        return Err("Swap amounts must be positive uint120 values.");
    }
    Ok(n)
}
fn bp(v: &Value, limit: u64) -> Result<u16> {
    v.as_u64()
        .filter(|b| *b <= limit)
        .map(|b| b as u16)
        .ok_or("Invalid swap fee rate.")
}
fn percentage(rate: u16) -> String {
    format!("{}.{:02}%", rate / 100, rate % 100)
}
fn npk(master: Fr, random: &[u8; 16]) -> Result<Word> {
    Ok(be(poseidon(&[
        master,
        Fr::from_be_bytes_mod_order(random),
    ])?))
}

#[derive(Default)]
struct Abi(Keccak256);
impl Abi {
    fn word(&mut self, raw: &[u8]) {
        self.0.update(&[0u8; 32][raw.len()..]);
        self.0.update(raw);
    }
    fn n(&mut self, n: u128) {
        self.word(&n.to_be_bytes());
    }
    fn tag(&mut self, label: &str) {
        self.word(&Keccak256::digest(format!("SwapAdapt.v3.{label}")));
    }
    fn domain(payment: &Payment, kind: Kind, label: &str) -> Self {
        let mut abi = Self::default();
        abi.tag(label);
        abi.n(3);
        abi.n(payment.chain.into());
        abi.word(&payment.adapt_contract);
        abi.tag(if kind.shielded() { "modeA" } else { "modeC" });
        abi
    }
    fn hash(self) -> Word {
        self.0.finalize().into()
    }
}

enum Payout {
    Note(Word),
    Gateway { input: u128, net: u128 },
}
struct Asset {
    token: [u8; 20],
    value: u128,
    payout: Payout,
}
impl Asset {
    fn parse(v: &Value, gateway: bool) -> Result<Self> {
        let t = &v["token"];
        fields(t, &["tokenType", "tokenAddress", "tokenSubID"])?;
        let token = bytes(&t["tokenAddress"])?;
        if token == [0; 20]
            || !display::valid_case(t["tokenAddress"].as_str().ok_or(INVALID)?, &token)
            || t["tokenType"].as_u64() != Some(0)
            || number(t["tokenSubID"].as_str().ok_or(INVALID)?)? != 0
        {
            return Err("Swap requires an ERC-20 token.");
        }
        if gateway {
            fields(
                v,
                &[
                    "token",
                    "grossUnshieldValue",
                    "gatewayShieldInputValue",
                    "shieldedReceiveValue",
                ],
            )?;
            let value = amount(&v["grossUnshieldValue"])?;
            let input = amount(&v["gatewayShieldInputValue"])?;
            let net = amount(&v["shieldedReceiveValue"])?;
            if net > input || input > value {
                return Err("Inconsistent swap gateway amounts.");
            }
            Ok(Self {
                token,
                value,
                payout: Payout::Gateway { input, net },
            })
        } else {
            fields(v, &["token", "value", "recipientNpk"])?;
            let key = bytes(&v["recipientNpk"])?;
            field(key)?;
            Ok(Self {
                token,
                value: amount(&v["value"])?,
                payout: Payout::Note(key),
            })
        }
    }
    fn encode(&self, abi: &mut Abi) {
        abi.n(0);
        abi.word(&self.token);
        abi.n(0);
        abi.n(self.value);
        match self.payout {
            Payout::Note(key) => abi.word(&key),
            Payout::Gateway { input, net } => {
                abi.n(input);
                abi.n(net);
            }
        }
    }
}

fn list(v: &Value, gateway: bool) -> Result<Vec<Asset>> {
    let items = v
        .as_array()
        .filter(|a| (1..=4).contains(&a.len()))
        .ok_or("Expected one to four swap assets.")?;
    let assets = items
        .iter()
        .map(|a| Asset::parse(a, gateway))
        .collect::<Result<Vec<_>>>()?;
    if assets.windows(2).any(|a| a[0].token >= a[1].token) {
        return Err("Swap token lists must be unique and sorted.");
    }
    Ok(assets)
}

/// Every receiving note must resolve to this account. For a taker the same
/// note key must also open from the encrypted re-shield target.
fn check_receipts(
    wallet: &Wallet,
    kind: Kind,
    swap: &Value,
    receive: &[Asset],
) -> Result<Option<Word>> {
    const WRONG: &str = "Swap proceeds must go to this private account.";
    let randoms = swap["receiveRandoms"]
        .as_array()
        .filter(|a| a.len() == receive.len())
        .ok_or(WRONG)?;
    let mut abi = Abi::default();
    if kind == Kind::Taker {
        if swap["targets"]
            .as_array()
            .is_none_or(|a| a.len() != receive.len())
        {
            return Err(INVALID);
        }
        abi.n(32);
        abi.n(receive.len() as u128);
    }
    for (i, asset) in receive.iter().enumerate() {
        let own = npk(wallet.owner.master, &bytes(&randoms[i])?)?;
        match asset.payout {
            Payout::Note(key) => {
                if key != own {
                    return Err(WRONG);
                }
            }
            Payout::Gateway { .. } => {
                let target = &swap["targets"][i];
                fields(target, &["recipientNpk", "ciphertext"])?;
                if bytes::<32>(&target["recipientNpk"])? != own {
                    return Err(WRONG);
                }
                let ct = &target["ciphertext"];
                fields(ct, &["encryptedBundle", "shieldKey"])?;
                let bundle = ct["encryptedBundle"]
                    .as_array()
                    .filter(|a| a.len() == 3)
                    .ok_or(INVALID)?;
                let mut encrypted = [0; 96];
                abi.word(&own);
                for (v, out) in bundle.iter().zip(encrypted.chunks_exact_mut(32)) {
                    let chunk = bytes::<32>(v)?;
                    out.copy_from_slice(&chunk);
                    abi.word(&chunk);
                }
                let shield = bytes(&ct["shieldKey"])?;
                wallet.verify_shield(&shield, &encrypted, &own)?;
                abi.word(&shield);
            }
        }
    }
    Ok((kind == Kind::Taker).then(|| abi.hash()))
}

struct Terms {
    kind: Kind,
    give: Asset,
    receive: Vec<Asset>,
    fee_bp: u16,
    fee_key: Word,
    unshield_bp: u16,
    until: String,
    hash: Word,
}

fn verify_order(wallet: &Wallet, p: &Payment) -> Result<Terms> {
    if !matches!(p.chain, 1 | 56 | 137 | 42161) || p.adapt_contract != ADAPTER {
        return Err("Unrecognized SwapAdapt deployment.");
    }
    let swap = p.swap.as_ref().ok_or(INVALID)?;
    let kind = match swap["kind"].as_str() {
        Some("sideA") => Kind::SideA,
        Some("sideB") => Kind::SideB,
        Some("maker") => Kind::Maker,
        Some("taker") => Kind::Taker,
        _ => return Err(INVALID),
    };
    if kind == Kind::Taker {
        fields(swap, &["kind", "order", "receiveRandoms", "targets"])?;
    } else {
        fields(swap, &["kind", "order", "receiveRandoms"])?;
    }
    let order = &swap["order"];
    let valid = order["validUntil"].as_u64().ok_or(INVALID)?;
    let until = OffsetDateTime::from_unix_timestamp(valid.try_into().map_err(|_| INVALID)?)
        .map_err(|_| INVALID)?
        .format(&Rfc3339)
        .map_err(|_| INVALID)?;
    let mut abi = Abi::domain(p, kind, "order");
    abi.n(6 * 32);
    abi.word(&bytes::<32>(&order["nonce"])?);
    abi.n(valid.into());
    let (a, b, fee_bp, fee_key, unshield_bp) = if kind.shielded() {
        fields(order, &["nonce", "validUntil", "fee", "assetsA", "assetsB"])?;
        let fee = &order["fee"];
        fields(fee, &["feeBP", "feeNpk"])?;
        let rate = bp(&fee["feeBP"], 5000)?;
        let key = bytes::<32>(&fee["feeNpk"])?;
        if key != [0; 32] {
            field(key)?;
        }
        abi.n(rate.into());
        abi.word(&key);
        (
            list(&order["assetsA"], false)?,
            list(&order["assetsB"], false)?,
            rate,
            key,
            0,
        )
    } else {
        fields(
            order,
            &[
                "nonce",
                "validUntil",
                "railgunShieldFee",
                "railgunUnshieldFee",
                "makerGives",
                "makerReceives",
            ],
        )?;
        let shield = bp(&order["railgunShieldFee"], 10000)?;
        let unshield = bp(&order["railgunUnshieldFee"], 10000)?;
        abi.n(shield.into());
        abi.n(unshield.into());
        (
            list(&order["makerGives"], true)?,
            list(&order["makerReceives"], false)?,
            shield,
            [0; 32],
            unshield,
        )
    };
    // Six-word dynamic tuple head and two arrays of static entries.
    abi.n(6 * 32);
    let width = if kind.shielded() { 5 } else { 6 };
    abi.n((7 + a.len() as u128 * width) * 32);
    for assets in [&a, &b] {
        abi.n(assets.len() as u128);
        for asset in assets {
            asset.encode(&mut abi)
        }
    }
    let hash = abi.hash();
    let (mut give, receive) = if matches!(kind, Kind::SideA | Kind::Taker) {
        (b, a)
    } else {
        (a, b)
    };
    if give.len() != 1 {
        return Err("A single-proof swap can send only one asset.");
    }
    let targets = check_receipts(wallet, kind, swap, &receive)?;
    let mut abi = Abi::domain(p, kind, "adapt");
    abi.tag(kind.side());
    abi.word(&hash);
    if let Some(targets) = targets {
        abi.word(&targets);
    }
    abi.n(if kind == Kind::Taker { 320 } else { 288 });
    abi.n(1); // party transaction count
    abi.n(1); // bytes32[][] outer array length
    abi.n(32);
    abi.n(p.nullifiers.len() as u128);
    for n in &p.nullifiers {
        abi.word(&be(*n));
    }
    if abi.hash() != p.adapt_params {
        return Err("Swap order does not match the signed adapter parameters.");
    }
    Ok(Terms {
        kind,
        give: give.remove(0),
        receive,
        fee_bp,
        fee_key,
        unshield_bp,
        until,
        hash,
    })
}

pub(super) fn review(wallet: &Wallet, p: &Payment) -> Result<Section> {
    let order = verify_order(wallet, p)?;
    let give = &order.give;
    let maker = order.kind == Kind::Maker;
    if p.unshield != if maker { 2 } else { 0 } {
        return Err(MISMATCH);
    }
    let send_token = checksum(&give.token);
    let meta = metadata(p.chain, &send_token);
    let send = quantity(give.value, meta);
    let mut card = Section {
        title: match order.kind {
            Kind::Maker => "Swap · Maker",
            Kind::Taker => "Swap · Taker",
            _ => "Private swap",
        },
        asset: meta.map(|m| m.0),
        amount: Some(send.clone()),
        rows: vec![
            (
                "Network",
                format!("{} · Chain {}", display::network(p.chain), p.chain),
            ),
            ("You send", send),
            ("Send token", send_token),
        ],
        details: vec![
            ("Order hash", hex0x(&order.hash)),
            ("Order side", order.kind.side().into()),
            ("Send amount", format!("{} base units", give.value)),
        ],
        ..Default::default()
    };
    let mut unknown = meta.is_none();
    let mut debit = give.value;
    let mut pending = Vec::new();
    if let Payout::Note(key) = give.payout {
        pending.push((key, give.value, "Pay to"));
        if order.kind.shielded() {
            let charge = crate::gateway::fee(give.value, order.fee_bp);
            debit += charge;
            card.rows.push((
                "Swap fee",
                format!("{} ({})", quantity(charge, meta), percentage(order.fee_bp)),
            ));
            if charge > 0 {
                pending.push((order.fee_key, charge, "Fee paid to"));
            }
        }
    }
    // Each expected note is consumed once. No extra outputs or relayer fees.
    let mut sent = false;
    let mut change = false;
    for output in &p.outputs {
        if output.token[12..] != give.token || output.value >= 1u128 << 120 {
            return Err(MISMATCH);
        }
        match &output.destination {
            Destination::Change if !change => {
                card.rows
                    .push(("Change to you", quantity(output.value, meta)));
                change = true;
            }
            Destination::Unshield(to)
                if maker && !sent && *to == ADAPTER && output.value == give.value =>
            {
                sent = true;
            }
            Destination::Npk(recipient, chain, random) => {
                let key = npk(recipient.master, random)?;
                let pos = pending
                    .iter()
                    .position(|&(expected, value, _)| expected == key && value == output.value)
                    .ok_or(MISMATCH)?;
                let (_, _, role) = pending.remove(pos);
                card.rows.push((role, recipient.address_for(*chain)));
            }
            _ => return Err(MISMATCH),
        }
    }
    if !pending.is_empty() || sent != maker {
        return Err(MISMATCH);
    }
    if let Payout::Gateway { input, net } = give.payout {
        card.rows.push(("Fees", quantity(give.value - net, meta)));
        card.rows.push(("Taker gets", quantity(net, meta)));
        card.details.push(("Gateway input", quantity(input, meta)));
        card.notices.push("A public withdrawal to SwapAdapt funds the taker's re-shield. This exposes the outgoing asset and amount.");
    }
    card.rows
        .push(("Debit excluding change", quantity(debit, meta)));
    for asset in &order.receive {
        let address = checksum(&asset.token);
        let m = metadata(p.chain, &address);
        unknown |= m.is_none();
        let received = match asset.payout {
            Payout::Note(_) => asset.value,
            Payout::Gateway { input, net } => {
                card.details.push(("Gateway input", quantity(input, m)));
                net
            }
        };
        if order.receive.len() == 1 && card.asset.is_some() {
            card.receive = m.map(|(ticker, _)| (ticker, quantity(received, m)));
        }
        card.rows.push(("You receive", quantity(received, m)));
        card.rows.push(("Receive token", address));
        card.details
            .push(("Receive amount", format!("{received} base units")));
        if order.kind == Kind::Taker {
            card.rows
                .push(("Fees from gross", quantity(asset.value - received, m)));
        }
    }
    if !order.kind.shielded() {
        card.details
            .push(("Pool shield fee", percentage(order.fee_bp)));
        card.details
            .push(("Pool unshield fee", percentage(order.unshield_bp)));
    }
    if unknown {
        card.notices
            .push("Unknown token. Check each token address and base amount independently.");
    }
    card.rows
        .push(("Receive to", "This private account".into()));
    card.rows.push(("Valid until", order.until));
    card.rows.push(("Swap contract", checksum(&ADAPTER)));
    Ok(card)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use zeroize::Zeroizing;

    const FIXTURES: [&str; 4] = [
        include_str!("../../tests/fixtures/swaps/side-a.json"),
        include_str!("../../tests/fixtures/swaps/side-b.json"),
        include_str!("../../tests/fixtures/swaps/maker.json"),
        include_str!("../../tests/fixtures/swaps/taker.json"),
    ];

    fn fixture(index: usize) -> Value {
        serde_json::from_str(FIXTURES[index]).unwrap()
    }
    fn wallet() -> Wallet {
        let words = bip39::Mnemonic::from_entropy(&[0; 16]).unwrap();
        let seed = Zeroizing::new(words.to_seed(""));
        Wallet::from_seed(&seed, 1).unwrap()
    }
    #[test]
    fn all_swap_sides_match_sdk_commitments() {
        let w = wallet();
        for (i, expected) in ["0.3 USDC (0.25%)", "1 DAI", "Taker gets", "Fees from gross"]
            .into_iter()
            .enumerate()
        {
            let r = w.review(&fixture(i)).unwrap();
            assert_eq!(r.valid_until(), Some(1_800_000_900));
            assert_eq!(r.sections().len(), 1);
            let content = r.lines().join("\n");
            assert!(content.contains(expected));
            assert!(content.contains("You send 120 USDC"));
            assert!(content.contains("Change to you 20 USDC"));
            assert!(content.contains("You receive"));
            let signed = w.sign(r).unwrap();
            assert_eq!(signed["signatures"].as_array().unwrap().len(), 1);
        }
    }
    #[test]
    fn swap_rejects_mismatched_outputs_and_unbound_orders() {
        let w = wallet();
        for (i, path, value) in [
            (0, "/outputs/1/value", json!("0x1000")),
            (0, "/outputs/2/random", json!(hex0x(&[5; 16]))),
            (0, "/outputs/2/recipient0zk", json!(w.address())),
            (0, "/swap/receiveRandoms/0", json!(hex0x(&[2; 16]))),
            (0, "/swap/order/validUntil", json!(1800000901u64)),
            (0, "/swap/order/fee/feeBP", json!(5001)),
            (0, "/swap/order/fee/feeBP", json!(24)),
            (0, "/swap/order/assetsA/0/token/tokenType", json!(1)),
            (0, "/boundParams/chainId", json!("0x2105")),
            (0, "/boundParams/adaptContract", json!(hex0x(&[1; 20]))),
            (0, "/nullifiers/0", json!(hex0x(&[6; 32]))),
            (1, "/swap/receiveRandoms/1", json!("0x1")),
            (2, "/outputs/1/recipientAddress", json!(hex0x(&[1; 20]))),
            (2, "/boundParams/unshield", json!(1)),
            (
                2,
                "/swap/order/makerGives/0/gatewayShieldInputValue",
                json!("0x1"),
            ),
            (
                3,
                "/swap/targets/0/ciphertext/encryptedBundle/1",
                json!(hex0x(&[0; 32])),
            ),
            (
                3,
                "/swap/targets/0/ciphertext/shieldKey",
                json!(hex0x(&[0; 32])),
            ),
            (3, "/swap/targets/0/recipientNpk", json!(hex0x(&[0; 32]))),
        ] {
            let mut request = fixture(i);
            *request["requests"][0].pointer_mut(path).unwrap() = value;
            assert!(w.review(&request).is_err(), "{path}");
        }
        let mut request = fixture(0);
        request["requests"][0]["outputs"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(w.review(&request).is_err());
        let mut request = fixture(1);
        request["requests"][0]["swap"]["order"]["symbol"] = json!("fake");
        assert!(w.review(&request).is_err());
        let mut request = fixture(1);
        request["requests"][0]["swap"]["order"]["assetsB"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(w.review(&request).is_err());
    }
}
