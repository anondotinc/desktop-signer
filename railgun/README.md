# Private transaction review and signing

This Rust crate handles RAILGUN V2 spending requests inside Desktop Signer.
It derives the private account, decodes payment instructions, builds the
outputs and signs the transaction it reviewed. The requesting wallet
prepares the proof and handles submission.

Start with the [illustrated transaction example](../docs/transaction-engine.md)
or the [wallet protocol](../docs/protocol.md#anon_signprivate).

## Follow a request through the code

1. **Open the account.** The [vault](../src/vault.rs) passes the BIP39 seed and account index to [`Wallet::from_seed`](src/lib.rs). The software wallet uses hardened paths `m/44'/1984'/0'/0'/index'` for spending and `m/420'/1984'/0'/0'/index'` for viewing. An imported EVM key cannot derive this private account.
2. **Validate the request.** The [desktop dispatcher](../src/protocol.rs) checks the outer envelope and extracts the optional device selector. It passes the parameter object to `Wallet::review`. The [payment parser](src/review.rs) checks the account and all proof groups together, then builds structured sections for review.
3. **Obtain local consent.** The [desktop UI](../src/review_ui.rs) displays the decoded action, required checks and fingerprint. The [app](../src/main.rs) enforces the hold, lock and expiry rules. It limits the request deadline further when `Review::valid_until()` reports an earlier order or schedule deadline.
4. **Sign the reviewed fields.** [`Wallet::sign`](src/lib.rs) consumes that review, checks its owner and builds each payment in order. [Note construction](src/notes.rs) produces commitments and the encrypted note data. The signer hashes the root, bound parameters, ordered nullifiers and commitments locally with Poseidon. [Signature generation](src/keys.rs) checks each Baby Jubjub EdDSA signature against the spending public key before returning it.
5. **Verify in the wallet.** Check the reply against the original account and intent. Reconstruct the ordered outputs, commitments, ciphertexts and bound parameters, then verify every signature against the expected public inputs before proving. All signatures return together, but individual proofs can execute separately.

The crate relies on the calling app for transport, consent and session
deadlines. It opens no sockets and writes no files. It cannot tell whether
the supplied root is current, an input is unspent, the recipient is the
intended person or a payment has settled.

## What the user should check

Compare the full request fingerprint with the wallet. Check each payment
group, including its network, token, amount, destination and fee. Compare
any broadcaster address independently. A fee pays a recipient too. The
review excludes change returned to your own account from the displayed
debit. If the signer cannot establish token units from its local metadata,
check the contract and raw value before deciding.

**Viewing access is a separate decision.** `Wallet::address()` supplies
the all-chain private address. `Wallet::viewing_key()` produces a
shareable viewing key encoded as a hex MessagePack map containing `vpriv`
and `spub`. The [export path](../src/export.rs) encrypts it for the approved
recipient. A recipient who keeps this key may continue reading past and
future private activity after disconnecting.

## Request fields

For `anon_signPrivate`, `params[0]` contains the full private address in
`account` and one to eight proof groups in `requests`. All groups must
use the same chain. A gateway withdrawal also includes a top-level
`gateway` object. Use named JSON fields, `0x` hex strings for bytes and
large integers, and JSON integers for `treeNumber`, `unshield` and
`outputType`.

| Per-group field | What the parser checks |
| --- | --- |
| `merkleRoot` | A nonzero canonical 32-byte BN254 field element. |
| `nullifiers` | One to four nonzero canonical 32-byte field elements. Repeated inputs are refused across all groups. |
| `boundParams` | A 16-bit `treeNumber`, 48-bit `minGasPrice`, positive `chainId` up to 9,007,199,254,740,991 and `unshield` mode. Mode 0 is private, 1 is a withdrawal and 2 requires a supported redirect. |
| `boundParams.adaptContract` and `adaptParams` | For ordinary payments omit both or supply 20 and 32 zero bytes. Other values must match a supported route. |
| `outputs` | One to three outputs. Inputs and outputs together cannot exceed five. Every output in a group uses the same token. |
| `walletSource` | Optional 15-byte source value. |

Each output has a `kind`, a `tokenHash` containing twelve zero bytes and a
nonzero 20-byte ERC-20 contract address, and a `value` below 2¹²⁰. Only
change can have zero value. Output order matters.

| Kind | Destination and placement |
| --- | --- |
| `broadcaster` | Optional first output. `recipientMasterPublicKey` and `recipientViewingPublicKey` identify the fee recipient. |
| `change` | At most one, before payments and after any broadcaster. The signer supplies its own recipient. |
| `transfer` | `recipient0zk` must be valid for all chains or the current chain. Omit `outputType` or set it to 0. Omit `memo` or use `0x`. |
| `npk` | A swap output with `recipient0zk` and the order's fixed `random` value. |
| `unshield` | Must be last and agree with the withdrawal mode. `recipientAddress` is a nonzero 20-byte EVM address. |

The parser rejects unsupported adapter bindings. It does not accept
arbitrary signing digests, RAILGUN V3 requests, NFTs or nonempty memos.

## Special routes

| Route | Additional review |
| --- | --- |
| [Gateway](src/gateway.rs) | The same withdrawal instructions bind the payout, fees and ordered inputs across groups. See the [synthetic withdrawal](../tests/fixtures/gateway/gateway-withdrawal.json). |
| [Swap](src/swaps.rs) | One group contains `swap`. Check the order, the party's side, outputs and deadline. |
| [Scheduled payment](src/schedule.rs) | One group contains `schedule`. Check the recipient, execution window and any redirect. |
| [Private bundle fee](../src/bundles/fee.rs) | One group has `bundleAccount`, a broadcaster and optional change. The desktop app checks the matching EVM account and authenticates the fee information for a later bundle review. |

A swap, scheduled payment or private bundle fee must be reviewed on its
own. A private fee review does not authorize the bundle's other calls.

## Reply and tests

The result contains a `signatures` array in request order. Each entry has
`R8`, `S` and `clearSign` with `msgHash` and ordered `outputs`. Every output
has a `kind` and a hex `response`. The signer chooses fresh note randomness
except where the swap order fixes it. For a bundle fee the desktop app
uses the engine's fee information to produce `clearSign.feeReceipt`.

The [Rust tests](src/tests.rs) cover derivation, malformed requests,
account changes, signature checks, fresh note randomness, recipient
networks and gateway payment ordering. With the [locked dependencies
available](../README.md#build-it-yourself), run this from the repository root.

```sh
cargo test --offline --locked -p anon-railgun
```

These are local checks using synthetic inputs. They do not establish
blockchain state or guarantee constant-time execution. Some field and
curve operations are variable-time. Clearing key buffers cannot guarantee
that compiler copies, swap or process dumps contain no sensitive data.
See [security boundaries](../docs/security.md).
