# Desktop Signer updates

Open **Updates** on the locked screen to see what changed. When a newer verified release is available, **Update available** opens its highlights, download size and checksum. **Download** opens the platform archive in your browser. Select **Verify archive** on the saved file before installing it yourself. The signer never installs an update.

## When the signer checks

**Check for updates weekly** is on by default for new installations. The app waits for the focused Unlock screen to be idle, with no credentials entered. It checks the signed announcement at `downloads.anon.inc` when due. There is no background service. You can use the signer immediately and continue offline.

- After a successful check, the next automatic check is due in seven days.
- If the service is unavailable, automatic checks retry no sooner than the next day. You can always select **Check for updates** yourself.
- Turn off **Check for updates weekly** in **Updates** to stop automatic checks. You can still check manually or import a signed file.

The signer remembers the preference and timing locally. For a pending update, it can keep a copy of the signed public announcement. It verifies the signature and version before offering it again. For details about the connection, see the [security guide](../security.md).

## Update an offline computer

1. Keep the signing computer disconnected and turn off **Check for updates weekly**.
2. On a connected computer, save the [signed update file](https://downloads.anon.inc/desktop-signer/updates/stable.json) as `stable.json` without changing its contents. Get the matching platform archive.
3. Transfer both files to the disconnected computer. On the locked signer, choose **Updates → Open update file** and select `stable.json`.
4. For a newer release, read the changes and choose **Verify archive**. Select the archive you intend to install. Stop if it fails to match.

A disconnected computer cannot tell if a newer announcement exists. An announcement matching the installed version shows that version’s status. For a first installation, use the [independent verification instructions](../verification.md).

## Prepare a release

1. Edit [the bundled highlights](../../assets/updates.json) before building. Match the Cargo version without a leading `v`. Use 1–8 distinct, trimmed lines of printable ASCII, each 1–200 characters. Describe changes users can see. Put full installation details and limitations in the versioned release notes.
2. Check the [pinned Ed25519 public key](../../assets/update-key.hex) against an independently trusted record. Existing installs verify updates with the key built into those apps. Replacing the key in a later build does not change older installations.
3. Follow the [release guide](README.md) to build, sign, notarize and verify the three packages, `SHA256SUMS` and `release.json`. Keep these five immutable files together. The announcement is a separate, signed object at `desktop-signer/updates/stable.json`.

Run these commands from a reviewed Git checkout with Node 22 and Bash. Set `SHA` to the full reviewed commit and `PUBLISHED` to the stable release date in UTC, in `YYYY-MM-DD` format. Use the same date on retries.

```sh
TAG=v0.1.0
DIR=target/notarized-releases/$TAG
FEED=target/stable.json
update=(node scripts/publish-update.mjs "$TAG" --dir "$DIR" --commit "$SHA" --published "$PUBLISHED")
"${update[@]}"
```

This default dry run stays offline and writes nothing. Verify the displayed source commit, highlights, date, sizes and hashes against the approved release. The script compares the public key, highlights and versioned notes with the committed files. It requires a notarized Mac build with device unlock enabled.

## Sign offline

On the signing Mac or Linux computer, set `KEY_PATH` to the absolute path of the operator’s Ed25519 PKCS#8 PEM file. Keep it outside the checkout. It must have one link, belong to the current user and have permissions `0400` or `0600`. The command reads the file locally, verifies the signature against the pinned key and creates a new output file. It refuses to replace an existing file.

```sh
"${update[@]}" --private-key "$KEY_PATH" --out "$FEED"
"${update[@]}" --feed "$FEED"
```

Transfer only the signed announcement to the release workstation alongside the approved package set. Check `feedSha256` against the signing computer’s output. The upload step uses the public verification key and requires no signing key.

## Announce the verified downloads

Set the release bucket credentials as in the [release guide](README.md). The publisher accepts only the `downloads` bucket and the fixed Desktop Signer path. For a read-only origin check, run the following command.

```sh
delivery=(--feed "$FEED" --account-id "$R2_ACCOUNT_ID" --bucket downloads)
"${update[@]}" "${delivery[@]}" --check-origin
```

The origin check only reads the current announcement. It reports `vacant`, `identical` or `newer` when the candidate can proceed. A missing bucket, an unverified response, an invalid signature, a version rollback, a date rollback or different content at the same version stops the command.

Publish the verified GitHub release and the five versioned CDN files first. Confirm the Git tag points at `SHA` locally and on GitHub. Once this is the latest public stable release, run the final step.

```sh
"${update[@]}" "${delivery[@]}" --execute
```

The script checks the five public downloads byte for byte, then verifies the GitHub tag, release notes and five published asset digests. It creates a missing announcement with `If-None-Match` or replaces an older one with `If-Match` using the exact ETag it read. These [conditional writes](https://developers.cloudflare.com/r2/api/s3/conditional-operations/) prevent a concurrent promotion from silently overwriting another announcement. It reads the signed file back from the origin and the public URL. Keep this URL out of long-lived CDN cache rules.

If the final check fails, inspect the reported stage. Retry with the identical signed file. A matching origin object is left in place and both destinations are verified again. For a correction, issue a newer release.

## Format and checks

The [publisher](../../scripts/publish-update.mjs) and [signer](../../src/updates.rs) use one compact UTF-8 JSON envelope up to 16 KiB, with no trailing newline. Its fields are `payload` and `signature` in that order, encoded as standard padded base64. The Ed25519 signature covers the exact decoded payload bytes.

The compact payload fields, in order, are `schema` (`anon-desktop-signer-updates-v1`), `version`, `commit`, `published`, `highlights` and `assets`. Each version component is a canonical integer from 0 to 65535. The three archive entries use `name`, `size` in bytes and `sha256`. Sizes must be 1 byte to 128 MiB. The client derives each URL from the version and expected platform filename on the fixed downloads host.

```sh
node --test scripts/publish-update.test.mjs scripts/publish-release.test.mjs scripts/verify-cdn.test.mjs
cargo test --workspace --locked updates
```
