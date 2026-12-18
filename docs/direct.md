# Sign through a live link

Use a live link when a wallet already knows your phrase vault's public and
private addresses and account index. A link accepts
only [`anon_signPrivate`](protocol.md#anon_signprivate). Share account
addresses separately before pairing. An imported EVM key cannot sign a
private transaction.

**A live link breaks an air gap.** For a disconnected signer, keep links
closed and turn off [weekly update checks](releases/updates.md). Move a
[request file or Secure transfer](protocol.md) and its reply by hand.

## Connect your wallet

Find **Connect a wallet for private signing** on the locked screen or Home.

| Wallet location | How to connect |
| --- | --- |
| This computer | Select **Connect on this computer**. Enter the displayed code in the wallet that initiated the request. If you choose **Copy code**, clear your clipboard and its history after pasting. |
| Phone | Select **Connect a phone over Wi-Fi**. Use trusted Wi-Fi shared with the phone. Enter the computer's private IPv4 address and select **Start local network link**. Scan the QR code from the wallet or choose **Enter code manually**. |

Only give the code to the intended wallet. Anyone with the code and network
access to the signer can send requests and collect approved replies during
the session. The code disappears when the wallet pairs. A successful
connection alone does not identify the wallet or approve a payment.

## Review and return a signature

1. If prompted, unlock the vault for the account the wallet is using. If the addresses differ, stop and check the account on both sides.
2. Compare the full request fingerprint on both screens. Check the network, recipients, payments, fees and each proof group. Decline anything unexpected.
3. Select each required acknowledgement and hold the approval button for 1.25 seconds, or choose **Reject**. The vault locks after the decision.
4. When **Signature approved** appears, keep the signer open for the wallet to collect the reply. **Signature delivered** means the wallet acknowledged collection. Check the wallet separately for submission and settlement.
5. Choose **End link** when finished. Each new request needs a fresh unlock and review.

<img src="ux/direct-approved.png" alt="After approval the vault is locked while the wallet has time left to collect the private signature" width="540">

A link lasts at most **ten minutes**. Two minutes without local input,
Escape, **End link**, closing the window or detected minimization can
end it sooner. Wallet polling does not count as input. A request can have
an earlier deadline, including for collecting its reply. Ending a link
discards any outstanding reply and cannot revoke signatures already received.

If a connection fails, check the wallet before signing again. The browser
or OS may require local network permission. Reject an outstanding review
or end the link on the signer if the wallet disconnects. You can switch
to file transfer with a new request. [Activity](activity.md) can show that a
reply was created even if the wallet never collected it.

## Inspect the connection

The [listener](../src/direct/http.rs) exists only during the foreground
session. It binds `127.0.0.1` or the selected private IPv4 interface on a
system-assigned port. It does not use discovery or a relay. A same-computer
link shares the operating system with the wallet.

The displayed code is `anon-link-v1:<IPv4>:<port>:<64 lowercase hex digits>`.
Ignore spaces used to group the digits on screen. The last 32 bytes are
the temporary encryption key. Never include the code in logs or URLs.

- Each exchange is one HTTP/1.1 `POST /v1` with the exact advertised IP and port as `Host`, a fixed `Content-Length` and `text/plain` UTF-8 content. The encrypted frame limit is 512 KiB. The original request limit is 192 KiB. The listener rejects cookies, authorization headers and transfer encoding.
- Browser origins are accepted only on loopback, for `https://app.anon.inc` or a Chrome extension origin with a valid ID shape. Native clients omit `Origin`. The origin check does not establish which extension is trusted.
- Each direction uses `anon-link-v1.<nonce>.<body>`. The nonce is 12 fresh random bytes in lowercase hex. The body is AES-256-GCM ciphertext and its tag in unpadded base64url. Associated data is `anon-link/v1/request` for requests and `anon-link/v1/reply/<request nonce hex>` for replies. Reused nonces are refused across both directions. The link ends at 8,192 tracked nonces.
- Each encrypted JSON message includes `op`, `id` and `account`. Use the original 32-character lowercase hex request ID. The account value is the lowercase SHA-256 hex digest of UTF-8 `anon-link/v1/account/<lowercase 0x EVM address>/<full RAILGUN address>/<decimal account index>`. Only `submit` adds `text` containing the exact request JSON string.
- Encrypted responses include `id` and `state`. Only `approved` includes `reply`, the original protocol reply as a string. Validate the authentication tag, ID, original fingerprint, account and signed fields before accepting a result.

## Request lifecycle

| Operation | Expected response |
| --- | --- |
| `status` | `locked` while waiting for local unlock. A matching account returns `ready` and binds the account to the session. An account mismatch returns `mismatch`. |
| `submit` | Requires a matching `ready` for the same ID. A valid private request enters `review`. A different active ID returns `busy`. Repeating identical bytes with fresh encryption preserves the review. Changed bytes or an unsupported request return `invalid`. |
| `status` during review or collection | `review` while awaiting a decision, `rejected` for refusal, `approved` with the reply until acknowledged or expired. Use a fresh nonce for each poll. |
| `ack` | After collection, removes the stored reply and returns `expired` for that ID. |
| `cancel` | Abandons a pending request or discards an uncollected reply. The signer remembers the cancelled ID as `rejected` for the rest of the session. Cancellation must reach the signer to take effect. |

Read the [session implementation](../src/direct.rs) and [lifecycle tests](../src/direct/tests.rs)
to trace approval, cancellation, retries and expiry.
