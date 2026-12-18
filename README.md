<img src="assets/icon/AnonDesktopSigner.png" alt="Anon Desktop Signer" width="84">

# Anon Desktop Signer

Review and approve wallet requests on a computer you control. Keep spending keys in an encrypted local vault. Your wallet prepares the request, verifies the reply and handles submission.

[Download v0.1.0](https://github.com/anondotinc/desktop-signer/releases/tag/v0.1.0) · [Audit it yourself](#audit-it-yourself) · [Build it yourself](#build-it-yourself) · [Transaction engine](docs/transaction-engine.md) · [Security](SECURITY.md)

**Source available for inspection.** This repository contains the desktop app, its Rust transaction engine, tests and release tools. You can build the signer without a wallet SDK or any other Anon checkout. Anon reserves rights to its original code and branding. See [source and assets](#source-and-assets).

## Use the signer

1. **Open a vault.** Create or import a wallet, or unlock an existing `.anonvault` file. Keep a separate offline backup of the recovery words, passphrase and account index or the original EVM key. Finish setup before minimizing the window.
2. **Bring in the request.** Open a file, paste the exact request or use Secure transfer. A temporary [live link](docs/direct.md) can receive private signing requests from an existing wallet profile.
3. **Check what you’re approving.** Compare the full fingerprint on both devices. Check the network, account, amounts, recipients, permissions, fees and any warning. The client name is a claim. Reject unexpected requests.
4. **Approve or reject.** Acknowledge any required steps and hold the action for 1.25 seconds. The signer locks the vault after a decision. Return only the approved reply to the wallet.

<img src="docs/ux/review.png" alt="Synthetic gateway withdrawal showing the amounts, fees and recipient the signer checks" width="540">

**For an air gap**, keep the signer on a separate computer disconnected from all networks. Transfer request and reply files by hand. Keep live links closed and turn off **Check for updates weekly** in **Updates**. Signing requires no network connection. Using two apps on one computer leaves them on the same operating system.

### Vaults and activity

One vault file holds one selected account. The [Vaults folder](docs/vaults.md) lets you select a saved file by name. A phrase vault supports a public address and a private address. An imported EVM key supports public-chain actions only.

| Unlock method | What to keep |
| --- | --- |
| Password | The file and a unique password of at least six characters. A longer password helps protect a copied file. |
| PIN | The vault, original device and OS account. A new 4–32 digit PIN uses the OS credential store and a retry delay after five failures. |
| Device | Your vault password or PIN as a fallback. The signed Mac release supports Touch ID or Mac authentication. Windows needs compatible Windows Hello setup. |

Read [unlock and recovery](docs/unlock.md) before moving a vault. Home shows the last three transaction reviews. [Activity](docs/activity.md) stores up to 200 local outcomes per vault when enabled. Search, filter, clear or export results. **CSV and JSON exports are unencrypted.** An approval means the signer created a reply. Check the wallet for delivery and settlement.

### Updates

Open **Updates** while locked to see what changed. Desktop Signer automatically checks `downloads.anon.inc` once a week when the Unlock screen is idle. If the check fails, it can retry after a day. Select **Check for updates** at any time, or turn off **Check for updates weekly**. A verified newer release shows a summary and a download link. You decide when to install it.

For an offline computer, transfer the [signed update file](https://downloads.anon.inc/desktop-signer/updates/stable.json) and the matching archive from a connected device. Choose **Open update file** and, when a newer build is offered, **Verify archive** before installing. See [how updates work](docs/releases/updates.md).

<img src="docs/ux/updates.png" alt="Locked Updates screen with version highlights, online and offline checks and weekly checks enabled" width="540">

## Audit it yourself

Start with [the transaction map](docs/transaction-engine.md). It follows a synthetic 100 USDC withdrawal from the requesting wallet through the private engine and back. The [security guide](docs/security.md) covers what the signer can establish offline.

| Question | Inspect |
| --- | --- |
| Where do keys enter memory? | [Vault format and derivation](src/vault.rs), [unlock methods](src/unlock.rs) and [account selection](src/device.rs) |
| How does the app interpret requests? | [Protocol](docs/protocol.md), [dispatcher](src/protocol.rs), [EVM calls](src/evm.rs) and [bundles](src/bundles.rs) |
| What does a private signature cover? | [Engine](railgun/src/lib.rs), [payment rules](railgun/src/review.rs), [notes](railgun/src/notes.rs) and [signatures](railgun/src/keys.rs) |
| Who approves the action? | [Review screen](src/review_ui.rs), [decision handling](src/main.rs) and [reply delivery](src/handoff.rs) |
| What gets stored or sent? | [Activity](src/history.rs), [Secure transfer](src/secure.rs), [live links](src/direct.rs), [update checks](src/updates/transport.rs) and [feed verification](src/updates.rs) |

For a packaged download, get `release.json` and `SHA256SUMS` from the [release](https://github.com/anondotinc/desktop-signer/releases/tag/v0.1.0). Compare the source revision with the tag. Verify the archive digest, the signer identity where available and the [signed update metadata](docs/verification.md). A checksum alone cannot identify who built a package.

## Build it yourself

Install [rustup](https://rustup.rs/) and the native build tools. The [pinned toolchain](rust-toolchain.toml) uses Rust 1.96.1.

| Platform | Native prerequisites |
| --- | --- |
| macOS, Apple silicon or Intel | Xcode Command Line Tools |
| Windows x86-64 | MSVC Rust toolchain, Visual Studio Build Tools with Desktop development with C++ and the Windows SDK |
| Linux x86-64 | C compiler, linker and pkg-config. Running the app requires X11 or Wayland, OpenGL and an XDG desktop portal for file dialogs. |

```sh
git clone --branch v0.1.0 --single-branch https://github.com/anondotinc/desktop-signer.git
cd desktop-signer
git rev-parse HEAD
rustc --version
cargo fetch --locked
```

Check that the full revision printed by Git matches `commit` in `release.json`. If you already have the source archive, use the extracted directory containing `Cargo.toml`. After fetching the locked dependencies you can disconnect.

```sh
cargo build --release --offline --locked --bin anon-desktop-signer
cargo test --workspace --offline --locked
```

Run `./target/release/anon-desktop-signer` or `.\target\release\anon-desktop-signer.exe` on Windows. Use a disposable vault for testing. The normal Mac source build supports Password and PIN. Device unlock in the distribution app uses a Developer ID profile and private Keychain group. A local build cannot reproduce the publisher’s signature or Apple’s notarization ticket.

See the [verification guide](docs/verification.md) for the full checks and an offline example. The [release guide](docs/releases/README.md) explains the platform builds, signing and update publication. Report security concerns [privately](SECURITY.md).

## Source and assets

Anon provides its original code and brand assets for inspection under [RIGHTS.txt](RIGHTS.txt). No general license to reuse, modify or redistribute them is granted. Third-party components retain their own licenses. See [Rust notices](RUST-NOTICES.txt) and [font notices](THIRD-PARTY-NOTICES.txt).
