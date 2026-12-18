# Verify a Desktop Signer download

Use a computer you trust. Keep the vault closed until you have checked the package. The [download page](https://github.com/anondotinc/desktop-signer/releases/tag/v0.1.0) lists platform limitations. Compare the release tag, signing identity and pinned verification key with records you trust independently. If any check fails, leave the archive unopened and [report the mismatch](../SECURITY.md).

## 1. Match the archive and source

Download your platform archive, `SHA256SUMS` and `release.json`. The two GitHub-generated source archives are separate from the packaged applications.

- On macOS run `shasum -a 256 <filename>`. On Linux run `sha256sum <filename>`.
- On Windows PowerShell run `Get-FileHash -Algorithm SHA256 -LiteralPath <filename>`.
- Substitute the actual path. Compare the whole hash of both the platform archive and `release.json` to their respective lines in `SHA256SUMS`. Check the archive name, byte length and digest against the manifest.

To check all three platforms at once, put the five downloaded files together and run `shasum -a 256 -c SHA256SUMS` or `sha256sum -c SHA256SUMS` there.

From a [source checkout](../README.md#build-it-yourself), run the following commands. The revision must match the full `commit` in the manifest. A downloaded GitHub source ZIP lacks Git history.

```sh
git rev-parse 'v0.1.0^{commit}'
git rev-parse HEAD
git status --short
```

The first two lines should agree and the working tree should be clean. Look for `macos_notarized` and `macos_device_unlock` both set to `true`. The checksums detect changed files. If an attacker could replace both files and checksums, a separate trust check would still be necessary.

## 2. Check the signed announcement

When upgrading from an earlier trusted app, choose **Updates** while locked. Check online or open the [signed file](https://downloads.anon.inc/desktop-signer/updates/stable.json) copied from another computer. For a newer version, choose **Verify archive** and select the actual download. The check reads the file locally. Install only the file you checked.

For a first installation you can check the signature without opening the app. Compare [the public key](../assets/update-key.hex) with an independently trusted copy. The following example runs offline with Node 22 from the source root. Save the announcement as `stable.json` beside the source directory. It verifies the Ed25519 signature before displaying the payload. Check the exact version, revision, filename, byte length and SHA-256 against step 1.

```sh
node --input-type=module <<'JS'
import { readFileSync } from 'node:fs'
import { createPublicKey, verify } from 'node:crypto'
const key = readFileSync('assets/update-key.hex', 'utf8').trim()
if (!/^[0-9a-f]{64}$/.test(key)) throw Error('Unexpected public key')
const publicKey = createPublicKey({ format: 'jwk', key: {
  kty: 'OKP', crv: 'Ed25519', x: Buffer.from(key, 'hex').toString('base64url')
} })
const raw = readFileSync('../stable.json')
if (raw.length > 16384) throw Error('Oversize file')
const envelope = JSON.parse(raw)
const bytes = Buffer.from(envelope.payload, 'base64')
const signature = Buffer.from(envelope.signature, 'base64')
if (!verify(null, bytes, publicKey, signature)) throw Error('Invalid signature')
const data = JSON.parse(bytes)
if (data.schema !== 'anon-desktop-signer-updates-v1') throw Error('Wrong announcement type')
console.log(JSON.stringify(data, null, 2))
JS
```

The stable URL advances. A valid announcement for a different version cannot authenticate your download. The app’s [complete verifier](../src/updates.rs) also applies schema, size, filename and version checks. To check all five files against a matching announcement, set `DIR` to their directory, `FEED` to the signed file path and `PUBLISHED` to the verified date in the payload. Run this read-only check from the matching Git checkout.

```sh
node scripts/publish-update.mjs v0.1.0 --dir "$DIR" --commit "$(git rev-parse HEAD)" \
  --published "$PUBLISHED" --feed "$FEED"
```

## 3. Inspect the application

On a Mac, expand the ZIP and run these checks in the extracted directory. Compare the Developer ID identity and team identifier to a trusted record. Gatekeeper should accept the app. Ticket validation uses Apple’s command-line tools.

```sh
codesign --verify --deep --strict --verbose=2 "Anon Desktop Signer.app"
codesign --display --verbose=4 "Anon Desktop Signer.app"
spctl --assess --type execute --verbose=4 "Anon Desktop Signer.app"
xcrun stapler validate "Anon Desktop Signer.app"
```

The Windows executable in v0.1.0 is unsigned. The Linux archive has no platform signature. Check the signed announcement and consider a local build if your verification policy requires one.

## 4. Repeat the checks from source

After `cargo fetch --locked`, use the pinned toolchain from the [build guide](../README.md#build-it-yourself). All these commands can run offline with dependencies and tools already installed.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
cargo test --workspace --offline --locked
cargo tree --offline --locked -p anon-railgun --depth 1 --edges normal
cargo test --offline --locked -p anon-railgun
node --test scripts/publish-release.test.mjs scripts/publish-update.test.mjs scripts/verify-cdn.test.mjs
```

Try the [synthetic 100 USDC example](transaction-engine.md) using the engine tests. They compare the one-group payout to a split payout and exercise rejected input. Use synthetic data for experiments. Some tests are explicitly ignored because they render walkthroughs, use OS credential storage or require a person at the device. Read them before opting in.

A source build lets you inspect and run the implementation. Matching versions alone cannot prove binary equivalence. Toolchain, SDK, native linker, signing and notarization can affect the output. See [how packages are built](releases/README.md) and the [limits of these checks](release-findings.md).
