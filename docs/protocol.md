# Wallet requests and replies · v1

The wallet prepares one request and displays its fingerprint. Desktop Signer
decodes the request locally and asks the user to approve or reject it.
The wallet must check the returned result before it uses a signature or
submits a transaction. The signer never submits a payment.

## Choose a transfer

- **Open request file** reads a `.anonrequest` or JSON file. For a disconnected computer, use removable media and keep live links and [online update checks](releases/updates.md) off.
- **Paste request** accepts the wallet's JSON. Paste only request text. Never paste a recovery phrase, private key, vault password or PIN. The signer trims whitespace around pasted text, so use compact JSON with no leading or trailing whitespace.
- **Secure transfer** uses a one-time code and encrypted text or files. Use it for account setup and other supported requests when you want the transfer contents encrypted.
- **[Live link](direct.md)** accepts private transactions from a wallet that already knows the account. Each approval needs a local review.

| Method | File or paste | Secure transfer | Live link | Reply after a plain request |
| --- | --- | --- | --- | --- |
| `anon_requestAccount` | Yes | — | — | Reply screen |
| `anon_exportViewingKey` | Yes | Yes | — | Reply screen, encrypted viewing data |
| `anon_authorizeSignIn` | Yes | Yes | — | Reply screen |
| `anon_authorizeSetup` | — | Yes | — | — |
| `anon_signMessage` | Yes | — | — | Reply screen |
| `anon_signTransaction` | Yes | — | — | Reply screen |
| `anon_signAuthorization` | Yes | — | — | File only |
| `anon_signBundle` | Yes | — | — | File only |
| `anon_signPrivate` | Yes | Yes | Yes | File only |

On **Reply ready**, choose **Save reply file** or **Copy reply**.
**Show QR** is available for encodable replies up to 2,200 bytes. A Secure
transfer returns an encrypted reply on this screen. For file-only replies,
choose a new destination when prompted during approval. Return only the
reply to the initiating wallet. Protect saved files and clear clipboard
history after use. A refusal or expired review creates no reply.

## Check the request

1. Compare the **entire fingerprint** on the signer and the initiating wallet. The claimed client name is unverified. The fingerprint lets you compare bytes and cannot identify who sent them.
2. Check the selected account, network, recipients, amounts, allowances, fees and any lasting permissions. Review each step separately.
3. If anything differs, reject the request. Otherwise acknowledge the required checks and hold the action button for 1.25 seconds. The vault locks after a decision.
4. Confirm the requesting wallet received and verified the reply. [Activity](activity.md) records local outcomes when enabled. It cannot confirm delivery or settlement.

## Request envelope

The [decoder](../src/protocol.rs) accepts one UTF-8 JSON object up to
196,608 bytes (192 KiB), including encoded data. Use one parameter object
inside `params`, exact field names and integer JSON numbers. The decoder
rejects duplicate keys. A synthetic account request looks like this.

```json
{
  "version": 1,
  "id": "0123456789abcdef0123456789abcdef",
  "expiresAt": 1800000000,
  "client": "extension",
  "method": "anon_requestAccount",
  "params": [{}]
}
```

Generate a fresh random 16-byte `id` in lowercase hex. Replace the example
`expiresAt` with a Unix timestamp in seconds after the signer's current
time and at most 600 seconds ahead. Some methods impose earlier deadlines.
The accepted `client` labels are `web`, `extension`, `mobile` and `cli`.

A reply has `version`, `id`, `method`, `requestHash` and `result`.
`requestHash` is the lowercase SHA-256 hex digest of the exact clear request
bytes without a `0x` prefix. For a file the digest includes any final
newline. Secure transfer hashes the decrypted request. Preserve the original
bytes for comparison. Reserializing a parsed object can change the digest.

Match all four correlation fields, the account and the complete approved
action before accepting a result. Check the signature itself when present.
The request ID and deadline are outside the blockchain signature. Expiry
cannot revoke a released signature or viewing key. Discard the pending
request if the account or terms change. Reopening the same file can start
another review while it remains valid.

## Secure transfer

Choose **Secure transfer** on Home. Scan the code directly into the wallet
or choose **Enter code manually**. Keep the code separate from the request.
Bring back the wallet's encrypted text or file, compare the clear request
fingerprint, and finish review within the two-minute transfer window.
**Any attempt consumes the code**, including an invalid file. Start again
with a fresh code if the attempt fails.

The [one-use exchange](../src/secure.rs) uses these formats.

| Item | Encoding |
| --- | --- |
| Code | `anon-pair-v1:` followed by 64 lowercase hex digits for a random 32-byte key |
| Request | `anon-request-v1.<nonce>.<ciphertext>` with associated data `anon-transfer/v1/request` |
| Reply | `anon-reply-v1.<nonce>.<ciphertext>` with associated data `anon-transfer/v1/reply/<requestHash>` |

Each direction uses AES-256-GCM, a fresh 12-byte nonce in lowercase hex and
unpadded base64url ciphertext including the 16-byte tag. The clear message
limit is 192 KiB and the protected request limit is 263,168 bytes. The code
protects the contents in transit. Whoever obtains it can use that channel.

## Method reference

### `anon_requestAccount`

Send `{}` for the main account. The result includes `methods` and an
`account` with `evmAddress`, `railgunAddress`, `accountIndex`, `kind` set to
`external` and `vendor` set to `anon-desktop`. A public-chain-only key
returns `null` for `railgunAddress`. Compare the returned addresses with
the signer before saving them. Sharing both addresses links them.

A phrase vault can instead select a [derived account](../src/device.rs)
using `device` with `purpose`, `chainId` and `index`. Purposes are `atomic`,
`non-atomic`, `position`, `deposit` and `gas`. The reply identifies that slot
and its public address, with no main or private address. Include the same
selector alongside `account` in later requests for that slot. The selector
does not change the main vault account or enable local Device unlock.

### `anon_exportViewingKey`

Send the main private address in `account` and a fresh, uncompressed P-256
`recipientPublicKey` in `0x` hex. Check the fingerprint on both devices.
**A recipient can keep reading past and future private activity after
disconnecting.** Export requires separate approval.

The [viewing export](../src/export.rs) returns `ephemeralPublicKey`,
`nonce` and `ciphertext` as lowercase hex without prefixes. It uses P-256
ECDH, HKDF-SHA256 with the ASCII request hash as salt and
`anon-desktop/viewing-key/v1` as context, then AES-256-GCM with that same
ASCII hash as associated data. The receiver should confirm the decrypted
viewing key matches the approved private address and keep it out of logs.

### `anon_authorizeSignIn`

Send the main EVM `account`, an uncompressed P-256 `devicePublicKey` in
`0x` hex and `timestampMs` within 90 seconds of the signer's clock.
The [sign-in review](../src/evm.rs) constructs a fixed EIP-191 message and
returns `walletSignature`. Compare the device fingerprint and recover the
expected signer from the exact message. This can authorize future sessions
and changes to payment addresses.

### `anon_authorizeSetup`

Use Secure transfer with the main phrase account. Provide `account`,
`username`, `zkAddress`, distinct uncompressed P-256 `devicePublicKey` and
`sessionPublicKey` values, `timestampMs`, a fresh 16-byte `nonce`,
`unlisted` and `registerPasskey` set to `false`. Encode the keys and nonce
as `0x` hex. [Setup validation](../src/evm/setup.rs) checks the two
addresses, name, visibility, keys and time, then reconstructs the account
setup message. Check the approved identity, device and first session when
verifying `walletSignature`.

### `anon_signMessage`

Send `account` and `message`. [Personal messages](../src/message.rs)
require visible text of 1–1,024 bytes using printable ASCII and line feeds.
The signer rejects reserved account-authority messages. It returns a
65-byte EIP-191 `signature` in `0x` hex. Verify the original text including
every space and newline. The signature has no chain restriction.

### `anon_signTransaction`

Use numeric `chainId` and canonical unsigned decimal strings for nonce,
gas and amounts. `value` is in wei. Fee caps are in wei per gas. This
example shows the single object inside `params`, with synthetic addresses.

```json
{
  "account": "0x1111111111111111111111111111111111111111",
  "chainId": 1,
  "nonce": "3",
  "maxPriorityFeePerGas": "2000000000",
  "maxFeePerGas": "30000000000",
  "gasLimit": "21000",
  "to": "0x2222222222222222222222222222222222222222",
  "value": "1234000000000000000",
  "data": "0x"
}
```

The [transaction decoder](../src/evm.rs) recognizes public chain IDs
1, 10, 56, 137, 8453, 42161 and 11155111. Individual operations have narrower
support. Calldata is limited to 65,535 decoded bytes. The signer accepts
only supported calls. Inspect [additional token calls](../src/extra_calls.rs)
and [shield and gateway checks](../src/shields.rs) for the specific rules.
Pay attention to unlisted token targets, raw amounts, unlimited allowances,
operator permissions and additional rollup fees.

Omit the access list. The signer builds a type 2 transaction with an empty
list or a type 4 transaction when a valid `authorizationList` is present.
Inspect every authorization in order, including any related account.
The result contains `signedTransaction` and `transactionHash`. Decode the
signed bytes, recover the sender, compare every field and recompute the
transaction hash before submission.

### `anon_signAuthorization`

Send `account`, `chainId`, `address` and `nonce`. The result contains one
EIP-7702 `authorization`. [Delegation rules](../src/bundles/auth.rs)
restrict the delegate by account and network. The zero address requests
removal. Check the recovered authority, target, chain and nonce. A delegation
can continue affecting the account after the original request expires.

### `anon_signBundle`

Send `account`, `chainId`, `kind`, `nonce`, `requireSuccess` and one to eight
ordered `calls`. Each call includes `to`, `data` and `value`. [Bundle
validation](../src/bundles.rs) handles `multicall` and `execute`. An
`execute` request also needs `minGasLimit`, `feeProof` and `feeReceipt`
from the corresponding private-fee flow. Inspect the [example
requests](../tests/fixtures/bundles) and [tests](../tests/bundles.rs).

The result contains a `signature`. Verify the domain, account, nonce,
failure policy and exact ordered calls. Even an estimate can create a real
signature. Submitting a public transaction containing signed calls requires
a separate review.

### `anon_signPrivate`

Send the main private `account` and structured `requests` described in the
[private engine guide](../railgun/README.md). A `device` selector is allowed
only for a matching bundle fee. The private account pays the fee and the
selected EVM account authenticates the receipt.

Verify the returned `signatures`, ordered outputs, commitments and bound
parameters against the original request before proving. Review all groups
together because each can execute separately. The [transaction map](transaction-engine.md)
follows a complete example.
