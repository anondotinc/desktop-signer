//! Strict ABI for RelayAdapt7702 call lists.
//! Reads dynamic data in canonical order. Offsets never drive allocation.
use super::*;

pub(super) fn word(n: usize) -> [u8; 32] {
    U256::from(n).to_be_bytes()
}
fn address_word(a: &Address) -> [u8; 32] {
    let mut out = [0; 32];
    out[12..].copy_from_slice(a);
    out
}
fn encode_calls(calls: &[Call]) -> Vec<u8> {
    let mut out = word(calls.len()).to_vec();
    let mut body = Vec::new();
    for call in calls {
        out.extend(word(calls.len() * 32 + body.len()));
        body.extend(address_word(&call.to));
        body.extend(word(96));
        body.extend(call.value.to_be_bytes::<32>());
        body.extend(word(call.data.len()));
        body.extend_from_slice(&call.data);
        body.resize(body.len().next_multiple_of(32), 0);
    }
    out.extend(body);
    out
}
fn payload(bundle: &Bundle) -> Vec<u8> {
    let mut out = Vec::new();
    let require = word(bundle.require as usize);
    if let Some(exec) = &bundle.execute {
        out.extend(word(96)); // one dynamic Transaction[]
        out.extend(word(96 + 64 + exec.proof.len()));
        out.extend(bundle.nonce.to_be_bytes::<32>());
        out.extend(word(1));
        out.extend(word(32));
        out.extend_from_slice(&exec.proof);
        out.extend(require);
        out.extend(exec.min_gas.to_be_bytes::<32>());
        out.extend(word(96));
    } else {
        out.extend(require);
        out.extend(word(96));
        out.extend(bundle.nonce.to_be_bytes::<32>());
    }
    out.extend(encode_calls(&bundle.calls));
    out
}
pub(super) fn preimage(bundle: &Bundle, account: &Address) -> Vec<u8> {
    let mut domain = Keccak256::new();
    domain.update(Keccak256::digest(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    ));
    domain.update(Keccak256::digest(b"RelayAdapt7702"));
    domain.update(Keccak256::digest(b"1"));
    domain.update(U256::from(bundle.chain).to_be_bytes::<32>());
    domain.update(address_word(account));
    let mut message = Keccak256::new();
    let kind = if bundle.execute.is_some() {
        "Execute(bytes32 payloadHash)"
    } else {
        "Multicall(bytes32 payloadHash)"
    };
    message.update(Keccak256::digest(kind.as_bytes()));
    message.update(Keccak256::digest(payload(bundle)));
    let mut out = vec![0x19, 0x01];
    out.extend(domain.finalize());
    out.extend(message.finalize());
    out
}

const BAD: &str = "Noncanonical or truncated RelayAdapt7702 ABI.";
pub(super) struct Cursor<'a>(pub(super) &'a [u8]);
impl<'a> Cursor<'a> {
    pub(super) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (body, tail) = self.0.split_at_checked(n).ok_or(BAD)?;
        self.0 = tail;
        Ok(body)
    }
    pub(super) fn number(&mut self) -> Result<U256> {
        Ok(U256::from_be_slice(self.take(32)?))
    }
    pub(super) fn small(&mut self) -> Result<usize> {
        self.number()?.try_into().map_err(|_| BAD)
    }
    pub(super) fn expect(&mut self, n: usize) -> Result<()> {
        if self.small()? != n {
            return Err(BAD);
        }
        Ok(())
    }
    fn boolean(&mut self) -> Result<bool> {
        match self.small()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BAD),
        }
    }
    pub(super) fn addr(&mut self) -> Result<Address> {
        if self.take(12)? != [0; 12] {
            return Err(BAD);
        }
        self.take(20)?.try_into().map_err(|_| BAD)
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.small()?;
        if n > max {
            return Err("ABI byte array exceeds signer limit.");
        }
        let data = self.take(n)?;
        if self
            .take(n.next_multiple_of(32) - n)?
            .iter()
            .any(|&b| b != 0)
        {
            return Err(BAD);
        }
        Ok(data)
    }
    fn calls(&mut self) -> Result<Vec<Call>> {
        let n = self.small()?;
        if !(1..=MAX_CALLS).contains(&n) {
            return Err("Expected one to eight calls.");
        }
        let start = self.0.len();
        let mut offsets = Cursor(self.take(n * 32)?);
        let mut calls = Vec::with_capacity(n);
        for _ in 0..n {
            offsets.expect(start - self.0.len())?;
            let to = self.addr()?;
            self.expect(96)?;
            let value = self.number()?;
            let data = self.bytes(MAX_DATA)?.to_vec();
            calls.push(Call {
                to,
                value,
                data,
                shield: None,
            });
        }
        Ok(calls)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Extras {
    fee_receipt: Option<Value>,
    fee_call: Option<usize>,
    shields: Option<Vec<Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Opening {
    index: usize,
    shield: Value,
}

pub(super) fn decode<'a>(
    chain: u64,
    multicall: bool,
    body: &'a [u8],
    extras: Option<&Value>,
) -> Result<(Bundle, &'a [u8; 65])> {
    let extras = match extras {
        Some(v) if v.is_object() => {
            Extras::deserialize(v).map_err(|_| "Invalid bundle sidecar.")?
        }
        Some(_) => return Err("Expected a bundle sidecar object."),
        None => Extras::default(),
    };
    let mut cur = Cursor(body);
    let (require, execute, nonce, sig_offset) = if multicall {
        if extras.fee_receipt.is_some() {
            return Err("Unexpected private fee receipt.");
        }
        let require = cur.boolean()?;
        cur.expect(128)?;
        (require, None, cur.number()?, cur.small()?)
    } else {
        cur.expect(128)?;
        let action_offset = cur.small()?;
        let nonce = cur.number()?;
        let sig_offset = cur.small()?;
        cur.expect(1)?;
        cur.expect(32)?;
        let proof = cur
            .take(action_offset.checked_sub(192).ok_or(BAD)?)?
            .to_vec();
        let require = cur.boolean()?;
        let min_gas = cur.number()?;
        cur.expect(96)?;
        let receipt = extras
            .fee_receipt
            .ok_or("Execute requires an approved private fee.")?;
        (
            require,
            Some(Execute {
                min_gas,
                proof,
                receipt,
            }),
            nonce,
            sig_offset,
        )
    };
    let mut calls = cur.calls()?;
    if let Some(shields) = extras.shields {
        if shields.is_empty() || shields.len() > calls.len() {
            return Err("Invalid shield count.");
        }
        for v in shields {
            if !v.is_object() {
                return Err("Expected a shield opening.");
            }
            let opening = Opening::deserialize(v).map_err(|_| "Invalid shield opening.")?;
            let call = calls
                .get_mut(opening.index)
                .ok_or("Invalid shield index.")?;
            if call.shield.is_some() {
                return Err("Duplicate shield opening.");
            }
            call.shield = Some(Shield::parse(&opening.shield)?);
        }
    }
    if sig_offset != body.len() - cur.0.len() {
        return Err(BAD);
    }
    let sig = cur.bytes(65)?.try_into().map_err(|_| BAD)?;
    if !cur.0.is_empty() {
        return Err(BAD);
    }
    Ok((
        Bundle {
            chain,
            require,
            nonce,
            calls,
            fee_call: extras.fee_call,
            execute,
        },
        sig,
    ))
}
