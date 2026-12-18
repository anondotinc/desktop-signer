# Reporting a security issue

Use [Anon's security contact](mailto:security@ahloop.com) to report suspected security issues privately. If this repository offers **Security → Report a vulnerability**, you can also use that private channel. Keep sensitive findings out of public issues and pull requests.

Include the Desktop Signer version, OS and architecture, the affected flow, the expected and observed behavior, and steps to reproduce the issue with synthetic data. For a package mismatch, include the download URL without temporary access parameters, the expected file hash and the hash you calculated. Leave the package unopened until its origin is clear.

**Do not send recovery words, keys, vaults, passwords, PINs, device credentials, pairing codes or live request and reply files.** Remove identifying addresses, account information, filenames and local paths from screenshots and logs. A signed reply may remain usable after a review ends. Activity exports are unencrypted.

## Review the design

- [Security boundaries](docs/security.md) describes what the signer can verify and what remains the wallet’s responsibility.
- [Vault storage](docs/vaults.md), [unlock methods](docs/unlock.md) and [Activity](docs/activity.md) describe the data that persists on a computer.
- [Request protocol](docs/protocol.md), [live links](docs/direct.md) and [private signing](railgun/README.md) describe the approval and transfer paths.
- [Verification](docs/verification.md), [known limitations](docs/release-findings.md) and [release preparation](docs/releases/README.md) explain the scope of automated checks.
