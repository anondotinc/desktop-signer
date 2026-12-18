//! Ledger's explicit ERC-20 / ERC-721 / ERC-1155 approval and token actions.
//! Recognizing a selector cannot establish that a target implements the ABI.
use crate::Result;
use anon_railgun::display::{checksum, metadata, Section};
use ruint::aliases::U256;

const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const OPERATOR: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65];
// Receipt registry on the five supported gateway networks.
const RECEIPT_COLLECTION: &str = "0x68c46f36d027671b434a81B3c496Fd1D749469cF";
const UNVERIFIED: &str =
    "Only the call format matches. Verify the contract independently. Its code may perform a different action.";

/// Both ordinary transactions and bundle children pass through this gate.
/// The previous layer handles protected gateway and proxy addresses first.
pub(crate) fn review(
    chain: u64,
    to: &[u8; 20],
    value: U256,
    data: &[u8],
) -> Option<Result<Section>> {
    let (&selector, args) = data.split_first_chunk::<4>()?;
    if !matches!(selector, TRANSFER | APPROVE | OPERATOR) {
        return None;
    }
    if args.len() != 64 || !value.is_zero() || args[..12] != [0; 12] {
        return Some(Err("Expected a canonical token call with no native funds."));
    }
    let target = checksum(to);
    let receipts = matches!(chain, 1 | 56 | 137 | 8453 | 42161) && target == RECEIPT_COLLECTION;
    let listed = metadata(chain, &target).map(|(ticker, _)| ticker);
    let amount = U256::from_be_slice(&args[32..]);
    if listed.is_some() && (selector == TRANSFER || selector == APPROVE && amount != U256::MAX) {
        // The ordinary token decoder handles listed transfers and finite limits.
        return None;
    }
    let party: &[u8; 20] = args[12..32].try_into().expect("20-byte address field");
    let clear = *party == [0; 20];
    if clear && (selector != APPROVE || listed.is_some()) {
        return Some(Err("A recipient, spender or operator is required."));
    }
    let party = checksum(party);
    let mut card = Section::default();
    if receipts {
        card.rows
            .push(("Collection name", "Anon ERC-1155 receipts".into()));
    }
    let call = match selector {
        TRANSFER if receipts => {
            return Some(Err("Not an Anon NFT registry method."));
        }
        TRANSFER => {
            if amount.is_zero() {
                return Some(Err("Empty transfer refused."));
            }
            card.title = "Unverified transfer";
            card.amount = Some(format!("{amount} base units"));
            card.rows.push(("To", party));
            card.notices
                .push("Token decimals are unknown. Check the exact number of base units.");
            card.caution = Some("I understand this unverified contract may behave differently from a token transfer.");
            "transfer(address,uint256)"
        }
        APPROVE if receipts => {
            card.rows.extend([
                ("Collection", target.clone()),
                ("Receipt ID", amount.to_string()),
                ("Approved address", party),
            ]);
            if clear {
                card.title = "Clear receipt approval";
                card.notices
                    .push("Other operators can still have collection-wide access.");
                card.caution =
                    Some("I understand this clears only the individual receipt approval.");
            } else {
                card.title = "Approve one receipt";
                card.notices.push("The approved address can transfer this receipt and take control of the assets it represents.");
                card.caution = Some("I understand this grants transfer rights for this receipt.");
            }
            "approve(address,uint256)"
        }
        APPROVE => {
            card.rows.push(("Spender", party));
            if let Some(symbol) = listed {
                card.title = "Unlimited approval";
                card.asset = Some(symbol);
                card.amount = Some(format!("Unlimited {symbol}"));
                card.notices.push("The spender can take your entire balance, including future deposits, until you revoke this allowance.");
                card.caution = Some("I understand the spender can take all my current and future tokens of this type.");
            } else {
                card.title = "Unverified approval";
                card.rows.push(("Amount or NFT ID", amount.to_string()));
                card.notices.push("The same call can approve a token allowance in base units or give access to one NFT. Even zero can be an NFT ID.");
                card.caution = Some(
                    "I understand this unverified approval can give access to my tokens or an NFT.",
                );
                if amount == U256::MAX {
                    card.rows.push(("Possible allowance", "Unlimited".into()));
                    card.notices.push("An unlimited allowance can cover your entire current balance and future deposits.");
                    card.caution = Some("I understand this unverified approval may grant unlimited access to my tokens.");
                }
            }
            "approve(address,uint256)"
        }
        OPERATOR => {
            if listed.is_some() || amount > U256::from(1) {
                return Some(Err("Invalid collection or operator approval flag."));
            }
            let grant = !amount.is_zero();
            card.title = if grant {
                "Grant operator access"
            } else {
                "Revoke operator access"
            };
            card.rows.extend([
                ("Collection", target.clone()),
                ("Operator", party),
                ("Scope", "All assets in this collection".into()),
                ("Allowed", if grant { "Yes" } else { "No" }.into()),
            ]);
            if grant {
                card.notices.push("This operator can move all of your NFTs or positions in the collection, including assets you receive later.");
                card.caution = Some(
                    "I understand the operator can transfer every asset I hold in this collection.",
                );
            } else {
                card.notices.push("This removes one operator's collection access. Other operators and individual approvals can remain active.");
                card.caution = Some(
                    "I understand this revocation applies only to this operator and collection.",
                );
            }
            "setApprovalForAll(address,bool)"
        }
        _ => unreachable!("selector checked above"),
    };
    if selector != OPERATOR && !receipts {
        card.rows.push(("Token contract", target));
        card.details
            .push(("Token amount", format!("{amount} base units")));
    }
    if listed.is_none() && !receipts {
        card.notices.push(UNVERIFIED);
    }
    card.details.extend([
        ("Call", call.into()),
        ("Selector", format!("0x{}", hex::encode(selector))),
        ("Calldata", format!("0x{}", hex::encode(data))),
    ]);
    Some(Ok(card))
}
