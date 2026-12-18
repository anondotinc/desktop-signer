# Build and publish Desktop Signer

The [user verification guide](../verification.md) covers downloaded packages. This guide follows a release from one reviewed Git revision through the operator’s signing and publication steps. Replace `v0.1.0` for the next stable version. Use Bash, Git, the pinned Rust toolchain, Python 3.11 or newer and Node 22. The [workflow](../../.github/workflows/desktop.yml) can run checks and prepare unsigned distribution inputs. It has no publication step.

## 1. Freeze the source

Update `Cargo.toml`, `Cargo.lock`, the marketing version and increasing build number in `macos/Info.plist`, [highlights](../../assets/updates.json) and a versioned [release note](v0.1.0.md). Review [update trust and key continuity](updates.md) before changing any update input. Keep the verification key public. Keep signing keys, Apple profiles and credentials outside the repository. Review dependency and font notices whenever dependencies change.

Use a clean checkout and capture the exact source commit. Run the [source checks](../verification.md) and exercise each unlock method using disposable vaults on supported hardware. Review the platform limitations and document any remaining manual checks.

```sh
TAG=v0.1.0
SHA=$(git rev-parse HEAD)
git status --short
cargo fetch --locked
python3 -I scripts/check-font-notices.py
python3 -I scripts/rust-notices.py --check
python3 -I scripts/test-build-release.py
python3 -I scripts/test-notarize-macos.py
python3 -I scripts/test-prepare-release.py
node --test scripts/publish-release.test.mjs scripts/verify-cdn.test.mjs scripts/publish-update.test.mjs
```

## 2. Build all three archives

On each native host, build the same clean commit with `scripts/build-release.sh "$TAG"`. A preview created with `--allow-dirty` is excluded from assembly. Each archive has a separate `.commit` file and `.sha256` file under `target/release-assets/`. Transfer those three groups of files to one release checkout. Run `python3 -I scripts/assemble-release.py "$TAG"` to check the inputs and create the preliminary set.

| Host | Required setup | Result |
| --- | --- | --- |
| macOS | Xcode tools and `rustup target add aarch64-apple-darwin x86_64-apple-darwin` | Universal application, minimum macOS 12 |
| Windows x86-64 | MSVC, Windows SDK and Git Bash | Portable executable, embedded icon and static C runtime |
| Ubuntu 24.04 x86-64 | Native compiler, linker and pkg-config | Linux binary and PNG icon |

For a hosted build, dispatch `desktop.yml` manually with the release tag input set and a ref pointing to `SHA`. After a successful run, use `python3 -I scripts/prepare-release.py "$TAG" --run "$RUN" --commit "$SHA"` in a fresh release checkout with the GitHub CLI. It verifies the manual run, commit and artifact digests, then compares the assembled files. Pin the inputs you approve. Use one complete set.

### How v0.1.0 was built

The Mac package uses both Apple targets. The Linux build runs the native x86-64 tools under emulation on Ubuntu 24.04. The Windows binary is a cross-build using the MSVC target, LLVM linker, Clang and licensed Microsoft headers and libraries. The native Windows route above is simpler for a separate build. To reproduce the cross-build settings on an Apple silicon Mac, point `sdk` to an independently obtained SDK layout with `crt` and `sdk` subdirectories. Install `x86_64-pc-windows-msvc` with rustup and run the following in Bash.

```sh
target=x86_64-pc-windows-msvc
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
export AR_x86_64_pc_windows_msvc="$CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"
export ARFLAGS_x86_64_pc_windows_msvc="-flavor link /lib"
export CC_x86_64_pc_windows_msvc="$(xcrun --find clang)"
export CFLAGS_x86_64_pc_windows_msvc="-isystem$sdk/crt/include -isystem$sdk/sdk/include/ucrt -isystem$sdk/sdk/include/shared -isystem$sdk/sdk/include/um"
. scripts/release-env.sh
export CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS"$'\x1f-Clink-arg=/Brepro\x1f-Ctarget-feature=+crt-static'
for lib in crt/lib/x86_64 sdk/lib/um/x86_64 sdk/lib/ucrt/x86_64
do
  export CARGO_ENCODED_RUSTFLAGS="$CARGO_ENCODED_RUSTFLAGS"$'\x1f'"-Clink-arg=/libpath:$sdk/$lib"
done
cargo rustc --release --locked --bin anon-desktop-signer --target "$target" -- -Clink-arg=/DEBUG:NONE
```

The executable is under `target/x86_64-pc-windows-msvc/release/`. The ZIP uses the same payload and archive routine as [the native packaging script](../../scripts/build-release.sh). The compiler, SDK and signing environment can affect output hashes.

## 3. Sign and notarize the Mac app

Set `MAC_SHA256` to the independently reviewed, pre-signing Mac archive digest. Use the release team’s Developer ID Application identity and an unexpired Developer ID distribution profile for the app with permission for its protected Keychain group. Keep a signed-in Xcode account for the same team on the Mac. Only an authorized operator can complete this step.

```sh
python3 -I scripts/notarize-macos.py "$TAG" --commit "$SHA" --sha256 "$MAC_SHA256"

signer_xcode_step() {
  python3 -I scripts/notarize-macos.py "$TAG" --commit "$SHA" --sha256 "$MAC_SHA256" \
    --identity "$DEVELOPER_ID" --team-id "$TEAM_ID" --provisioning-profile "$MAC_PROFILE" \
    --xcode "$1" --execute
}

signer_xcode_step stage
signer_xcode_step submit
# After Apple accepts the submission
signer_xcode_step finish
```

Keep `target/xcode-notary/` private and preserve the submission state. Submit sends the app to Apple. If interrupted, inspect the Xcode archive before retrying. While processing, retry only `finish`. The script checks the exported code against the approved input, verifies both slices, checks the ticket and tests protected Keychain access. Test the final app on a Mac with Touch ID.

```sh
python3 -I scripts/assemble-release.py "$TAG" --notarized-macos "$TEAM_ID"
DIR="target/notarized-releases/$TAG"
(cd "$DIR" && shasum -a 256 -c SHA256SUMS)
```

Keep only the three archives, `release.json` and `SHA256SUMS` in that final directory. Check both Mac flags, names, sizes and the full source revision. Follow [Sign offline](updates.md#sign-offline) to prepare and verify the signed announcement separately.

## 4. Verify, stage and publish

Review the final five files and the committed notes before creating the public release tag at `SHA`. Confirm the same tag in the local and remote repositories. Use the approved download account, `downloads` bucket and `desktop-signer` prefix. The first command is an offline rehearsal.

```sh
publish=(node scripts/publish-release.mjs "$TAG" --dir "$DIR" --commit "$SHA")
cdn=(--cdn --account-id "$R2_ACCOUNT_ID" --bucket downloads --prefix desktop-signer)
"${publish[@]}" --github "${cdn[@]}" --dry-run
node scripts/verify-cdn.mjs "$TAG" --dir "$DIR" --commit "$SHA" --preflight
"${publish[@]}" "${cdn[@]}" --check-origin
```

The public preflight can encounter cached missing responses. The origin check reads the bucket directly. Supply `ANON_RELEASE_R2_ACCESS_KEY_ID` and `ANON_RELEASE_R2_SECRET_ACCESS_KEY` to the R2 process only. For GitHub, give only the GitHub publisher the repository’s scoped `GH_TOKEN` or `GITHUB_TOKEN`. Never add access credentials to shell history or release logs.

1. Run `"${publish[@]}" --github --execute` to create or resume a matching draft. Compare its five downloads, tag, title and versioned notes with the reviewed set.
2. When public distribution is approved, run `"${publish[@]}" "${cdn[@]}" --execute`. The publisher writes versioned files conditionally and writes `release.json` last. Run `node scripts/verify-cdn.mjs "$TAG" --dir "$DIR" --commit "$SHA"` to verify the five public files.
3. Publish the verified GitHub draft as the latest stable release. Keep the committed notes unchanged. Check that anyone can download the exact five files.
4. [Announce the verified downloads](updates.md#announce-the-verified-downloads) last. Confirm the signed file at the public URL works in the locked app.

A partial run can resume with the same bytes. Investigate conflicts before taking any other action. Correct published content with a newer version.
