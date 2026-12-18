# What the signer can verify

Follow the [transaction map](transaction-engine.md) for an example, then read the [review logic](../src/protocol.rs) and the [approval flow](../src/main.rs). Report concerns [privately](../SECURITY.md).

## The computer is part of the trust boundary

Use a computer and operating system you trust. The signer must be able to use decrypted keys while you review and sign. Malware with access to the session, its memory or the display could compromise those keys or misrepresent a request. A compromised requesting wallet could prepare a harmful transaction. Review the signer’s own interpretation against your original intent.

For an air gap, disconnect a separate signing computer from all networks. Use files, turn off **Check for updates weekly** and keep live links closed. Keep backups and vaults off the requesting device. Removable media and transferred files still require care. The **Offline** indicator describes the signer’s current connection state. It cannot establish whether the whole machine is offline.

## From request to reply

| Check | What it establishes | What remains for you or the wallet |
| --- | --- | --- |
| [Request decoding](protocol.md) | The fields satisfy the supported method and account rules. | Treat source labels as unverified claims. Decline unexpected or unclear actions. |
| [Fingerprint](../src/protocol.rs) | Comparing every character helps detect a different request on the two screens. | A matching request can still be harmful. Verify the recipient and amounts separately. |
| [Public transaction](../src/evm.rs) | The signer reconstructs the transaction and decodes supported calls. | Contract state, execution, balances and final cost depend on the network. Pay attention to any unrecognized data or broad permissions. |
| [Private payment](../railgun/README.md) | The engine checks supported payment structure, derives outputs locally and signs reviewed groups. | The requesting wallet verifies the result, prepares the proof and handles submission. The signer cannot check live roots, unspent status or settlement. |
| [Approval](../src/main.rs) | A local review, required acknowledgements and a deliberate hold gate creation of a reply. | Once released, a signature may remain usable. Locking, disconnecting or clearing history cannot recall it. |

Pay special attention to [delegation and bundles](../src/bundles.rs), [message signing](../src/message.rs) and [viewing access](../src/export.rs). They can grant authority or disclose data beyond a single transfer. A viewing key can expose past and future private activity.

## Data on this computer

- [Vaults](vaults.md) contain encrypted account material. Keep an independent recovery backup. A copied password vault can be tested offline. Choose a long unique password when portability matters.
- [PIN and Device](unlock.md) use protected OS storage. Loss of this computer, its credential store or your OS account can affect access. Device authentication follows OS policy.
- [Activity](activity.md) stores local decisions when enabled. CSV, JSON, exported replies, transferred files and material on the clipboard have separate lifetimes. Protect or remove copies yourself.
- The [update schedule](../src/updates/schedule.rs) stores a local preference and check timing. Weekly checks are enabled by default. A pending signed announcement can remain on this computer and is verified again before display. You can disable automatic checks and still check manually.

## Connections

[Live links](direct.md) open a temporary connection for a paired wallet. A same-computer link shares the operating system with the wallet. A Wi-Fi link also relies on the local network. Compare pairing details and the full request fingerprint.

[Updates](releases/updates.md) use a separate helper while the vault is locked. It contacts a fixed HTTPS endpoint, with no vault, request, address or wallet identifier in the request. The host can observe connection metadata such as your IP address. The helper has deadlines and a response size limit. The app stops the check before unlocking. Opening a download in your browser uses that browser’s own network and privacy settings.

The app checks the signed announcement with a [pinned public key](../assets/update-key.hex). It offers a newer version for the current platform and verifies a chosen archive locally. A valid signature alone cannot prove freshness, prevent a service withholding an update or show that the reviewed source built the archive. See [verification](verification.md) and [limitations](release-findings.md).
