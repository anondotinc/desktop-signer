# v0.1.0 limitations

Use this page with the [release notes](releases/v0.1.0.md), [security boundaries](security.md) and [verification steps](verification.md).

| Area | What to take into account |
| --- | --- |
| macOS | The distribution app includes the protected Keychain group for Device unlock. Signing, entitlement and Keychain tests cannot stand in for a fingerprint on a physical sensor. macOS can offer a password fallback. Keep the vault unlock method and recovery backup. |
| Windows | The portable x86-64 executable was cross-built and has no Authenticode signature. Windows Hello still needs a hands-on test on compatible hardware. |
| Linux | The x86-64 build uses Ubuntu 24.04 under emulation. A virtual display or temporary keyring cannot represent every desktop or user session. PIN requires a working Secret Service provider. Device unlock is unavailable. |
| PIN and password | A device-bound PIN needs the original OS account and local protected record. A delay on this device cannot guarantee protection from an attacker controlling the OS. A password vault can be tested offline by anyone with a copy. Back up the recovery material separately. |
| Decisions | The review can only check data available locally. A signed reply may remain usable after disconnection. A local approval cannot establish that the wallet received the reply or that the network settled a transaction. |
| Updates | Weekly checks are on by default and can be turned off. Online requests expose connection metadata. The signature authenticates the announcement under the pinned key. An old valid file may be replayed or a newer one withheld. A newer archive still needs manual installation. |

The source and tests are available for independent review. These checks do not establish that a third party audited this release.
