# Desktop Signer transaction engine

**What would this account authorize?** The signer rebuilds the action from the supplied fields, shows its own interpretation and returns a reply only after local approval. The requesting wallet verifies the reply, prepares any proof and handles submission.

This map follows [v0.1.0](releases/v0.1.0.md). There are two local Rust packages in the [workspace](../Cargo.toml).

| Component | Responsibility |
| --- | --- |
| Requesting wallet, outside the signer | Select inputs, prepare a request, display its fingerprint, verify the result, prove and submit as needed. |
| [Desktop app](../src/), `anon-desktop-signer` | Unlock the vault, decode requests, review public transactions, obtain consent, enforce deadlines, sign public actions and deliver replies. |
| [Private engine](../railgun/), `anon-railgun` | Derive the private account, validate RAILGUN V2 payments, construct notes, sign the reviewed groups and check each generated signature. This library has no UI, network listener or file store. |

## Follow a transaction

[![Private transaction flow from the requesting wallet through the desktop app and private engine, then back to the wallet](transaction-engine.svg)](transaction-engine.svg)

Before review, the user unlocks a vault. A [phrase vault](../src/vault.rs) derives an EVM key and a private `0zk` identity from the same seed and index. An imported EVM key has no private account. A [stealth or gas selector](../src/device.rs) changes the EVM role for a review. For private requests it is allowed only for a matching bundle fee.

1. **Prepare the request.** The requesting wallet selects the private account, inputs and outputs. It sends [structured payment fields](../railgun/README.md) and displays a fingerprint. The signer computes the message to sign locally.
2. **Check the request.** [`protocol::review_input`](../src/protocol.rs) checks the clear request size (192 KiB maximum), strict JSON, version, ID, deadline (at most 10 minutes away) and single parameter object. The client name is a claim. The app computes a SHA-256 fingerprint of the exact clear request bytes.
3. **Build the review.** For `anon_signPrivate`, [`Wallet::review`](../railgun/src/lib.rs) accepts the parameter object. [`review::parse`](../railgun/src/review.rs) matches the account, checks the proof groups and builds ordered review sections. The private `Review` owns the validated payments. The app wraps that object with the original request identity, selected account and earliest applicable deadline.
4. **Ask the user.** The [native review screen](../src/review_ui.rs) asks the user to compare the fingerprint, acknowledge each step when there are multiple sections or a caution, and hold for 1.25 seconds. The [desktop app](../src/main.rs) enforces consent. The private library trusts its caller to do this.
5. **Sign once.** [`Review::approve_with_hash`](../src/protocol.rs) consumes the review, checks the clock and account again, and dispatches the stored action. [`Wallet::sign`](../railgun/src/lib.rs) rechecks the private owner and consumes the private review. It takes no replacement transaction data.
6. **Return the result.** The app binds the reply to the original ID, method and fingerprint. File and paste requests for private spending require an explicit reply file. [Secure transfer](../src/secure.rs) seals the reply. A [live link](../src/direct.rs) carries private requests only and returns the reply to the paired session. The app drops the unlocked wallet after a decision.
7. **Verify the reply.** The wallet checks the account, request, ordered outputs and signatures before proving and submitting. When recording is enabled, an [Approved activity entry](activity.md) means the signer generated a reply. Delivery, proof validity and settlement are separate.

Rejecting a request or letting the review expire drops the review and locks the vault. A deadline can prevent signing while a review is open. It cannot revoke a signature already released.

## Inside a private approval

Each request contains **1–8 groups on one chain**. Each group has **1–4 inputs**, **1–3 outputs**, at most **5 combined**, and a single token. The engine rejects repeated nullifiers (input identifiers) across the request. It checks the order of broadcaster fees, change, transfers and the final public withdrawal, where present. Change goes to the signer’s own private account.

| Route | What the signer checks | Source |
| --- | --- | --- |
| Private transfer or direct public withdrawal | Addresses, amounts, token, fee, change, withdrawal flag and output order. Ordinary payments require zero adapter fields. | [Payment review](../railgun/src/review.rs) |
| [Gateway withdrawal](../railgun/src/gateway.rs) | Every group must match the same payout, fees, unwrap choice and ordered inputs. | [Gateway](../railgun/src/gateway.rs) |
| [Swap](../railgun/src/swaps.rs) | One side of one order, amounts sent and received, bound outputs and deadline. | [SwapAdapt v3](../railgun/src/swaps.rs) |
| [Scheduled payment](../railgun/src/schedule.rs) | Recipient, time window and private or public payout route. A nonzero end time can shorten the review. The signer runs no scheduler. | [ScheduledPaymentAdapt v2](../railgun/src/schedule.rs) |
| [Private bundle fee](../src/bundles/fee.rs) | One broadcaster payment and optional change. The app matches the EVM account and authenticates a fee receipt. Signing the bundle calls requires a separate review. | [Fee rules](../railgun/src/review.rs) and [receipt](../src/bundles/fee.rs) |

Each swap, scheduled payment or bundle fee requires a single group in its own request. Unknown adapters are refused.

### What the signature covers

For each group, [`sign_payment`](../railgun/src/lib.rs) constructs the outputs in review order. [`notes::build`](../railgun/src/notes.rs) creates commitments and encrypts private notes. A direct withdrawal returns a commitment without a private ciphertext. Note randomness is fresh except where a verified swap fixes it.

```text
Reviewed parameters + ordered ciphertexts  →  bound parameter hash
Root + bound hash + ordered nullifiers + ordered output commitments
                                            →  Poseidon message hash
Message hash + local spending key            →  checked Baby Jubjub EdDSA signature
```

[`keys::sign`](../railgun/src/keys.rs) checks its generated signature against the spending public key. All groups must succeed before the engine returns `signatures[]`. Each entry has `R8`, `S` and `clearSign` with `msgHash` and ordered output responses. For a bundle fee the app replaces the internal `feeInfo` with `feeReceipt`. The wallet must verify the returned data against its original intent before proving. Separate proofs can execute independently.

| Value | Identifies |
| --- | --- |
| `requestHash` | The exact clear request bytes compared on both devices. |
| `clearSign.msgHash` | The private message built locally for one proof group. |
| `transactionHash` | The signed public transaction bytes returned by `anon_signTransaction`. |

### A 100 USDC gateway withdrawal

The [synthetic request](../tests/fixtures/gateway/gateway-withdrawal.json) has one withdrawal and a 10 basis point integrator fee. The signer calculates a 0.25 USDC pool fee, then 0.129675 USDC for the gateway and 0.09975 USDC for the integrator. The [local review](ux/review.png) estimates **99.520575 USDC** for the recipient.

The [two-group fixture](../tests/fixtures/gateway/gateway-split.json) has the same gross amount. The pool fee rounds down per group, so the estimate becomes **99.520576 USDC**. The [regression test](../railgun/src/tests.rs) checks both figures and rejects a reordered group list. A later [public proof submission](../src/shields/submission.rs) has its own public review for gas and calldata. The signer cannot verify a proof, live root or final payout offline.

## Where the other requests go

The [protocol](protocol.md) defines nine methods. Only `anon_signPrivate` invokes the private spending signature path.

| Method | Local handling | Approved result |
| --- | --- | --- |
| `anon_signPrivate` | [Private review and signing](../railgun/src/lib.rs) | Ordered signatures and output data |
| `anon_signTransaction` | [EVM](../src/evm.rs), [extra calls](../src/extra_calls.rs) and [shields](../src/shields.rs) | Signed transaction bytes and transaction hash |
| `anon_signAuthorization` | [Delegation](../src/bundles/auth.rs) | EIP-7702 authorization |
| `anon_signBundle` | [Ordered calls and fee checks](../src/bundles.rs) | Bundle signature |
| `anon_signMessage` | [Restricted text review](../src/message.rs) | Message signature |
| `anon_requestAccount` | [Account selection](../src/protocol.rs) | Addresses and supported methods for the selection |
| `anon_exportViewingKey` | [Explicit encrypted export](../src/export.rs) | Ongoing viewing access for the recipient, without spending authority |
| `anon_authorizeSignIn` | [Device enrollment](../src/evm.rs) | Sign-in authorization |
| `anon_authorizeSetup` | [Account setup](../src/evm/setup.rs) via Secure transfer only | Account creation authorization |

## What a source build includes

The [engine manifest](../railgun/Cargo.toml) and eight Rust implementation files define the private signing engine. It uses 19 direct crates.io dependencies for operations such as field arithmetic, hashing, encryption, data parsing and formatting.

| File under `railgun/src/` | What a reader can inspect |
| --- | --- |
| [`lib.rs`](../railgun/src/lib.rs) | Account construction, viewing export, review interface, transaction hash inputs and reply assembly |
| [`review.rs`](../railgun/src/review.rs) | Supported inputs, output ordering, validation policy, fee conditions and review contents |
| [`display.rs`](../railgun/src/display.rs) | Local token and chain metadata, amount formatting, address checksums and review sections |
| [`gateway.rs`](../railgun/src/gateway.rs) | Payout binding and fee calculations |
| [`swaps.rs`](../railgun/src/swaps.rs) | Order verification and supported swap routes |
| [`schedule.rs`](../railgun/src/schedule.rs) | Time and recipient rules |
| [`notes.rs`](../railgun/src/notes.rs) | Output construction, note encryption, bound parameters and shield verification |
| [`keys.rs`](../railgun/src/keys.rs) | Private key derivation and signature implementation |

**The dependency runs one way.** The app uses the engine’s shared display types, shield checks and [public submission helpers](../src/shields/submission.rs). Removing `railgun/` breaks the app build. The engine can run without the app. You can run the engine tests with the synthetic fixtures and locked public dependencies. The host still has to protect the keys, enforce consent and check deadlines.

To review the behavior locally with cached dependencies, run these commands from the signer root.

```sh
cargo tree --offline --locked -p anon-railgun --edges normal --depth 1
cargo test --offline --locked -p anon-railgun
cargo test --offline --locked --test shields --test bundles --test flows
```
