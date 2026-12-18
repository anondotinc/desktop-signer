# Unlock and recovery

An unlock opens the selected [vault](vaults.md). Each request still requires
its own review and approval. **Keep an independent recovery backup** before
relying on any unlock method. For a phrase wallet, keep the recovery words,
any BIP39 passphrase and the account index. For an EVM key vault, keep the
original private key.

## Choose your protection

| Choice on **Protect your vault** | What you enter | What you need next time |
| --- | --- | --- |
| **Password** | Enter a unique password twice. | The file and that password, including on another computer. |
| **PIN** | Enter 4–32 digits twice. Leading zeros count. | The file, PIN, original computer and OS user profile with its local records intact. |
| **Device** | Choose a fallback password and select **Save and set up device**. | The file and a successful system prompt on the enrolled computer, or the fallback password. |

New passwords need at least six characters, at least one non-whitespace
character and at most 1,024 UTF-8 bytes. A longer, unique password helps
protect a copied file. Anyone with a portable vault can try password guesses
offline. Entering digits under **Password** still creates a portable vault.
Choose **PIN** during setup if you want device binding and retry delays.

After restarting, select a file. The signer suggests PIN for a bound file
and Password otherwise. If you have enrolled the file, choose **Device**
again. The suggestion comes from the file header. The signer verifies the
encrypted contents during unlock.

## What to do if you lose access

| Situation | Next step |
| --- | --- |
| The system prompt fails or is unavailable | Switch to the original vault password or PIN. A PIN still needs its local records. |
| Device setup failed after saving a new file | Select **Use vault password** to open the saved file or **Retry device setup** to enroll again. |
| PIN unlock is unavailable | Check that you selected the right file, are signed in to the original OS account and can access its credential store. If previously enrolled, try **Device**. |
| The vault, password or local protection records are lost and no enrolled method works | Restore from your recovery backup into a new file. Compare the full addresses before using it. |

Keep your BIP39 passphrase separate from your vault password. The former
selects the account during import. The latter protects one encrypted file.
A recovery backup restores keys. It does not recover [Activity](activity.md),
device enrollments or pending replies.

## Make a PIN-protected copy

An older file protected by digits may still use the portable password
format. Opening it with those digits under **PIN** or **Password** leaves
its protection unchanged. To create a device-bound file, end any live link
and follow these steps.

1. Select the file, then **PIN → Create a PIN-protected copy**.
2. Enter the current password or PIN and a new random PIN twice.
3. Select **Save PIN-protected copy** and choose a new filename in a private folder.
4. Open the new file, check its addresses and confirm your backup works before retiring old copies.

**The original file still works with its original secret.** Check other
backups and synced copies. The new file gets a fresh binding, retry counter
and Activity list. A simple rename or exact copy keeps the old registration.

## PIN retry delays

| Consecutive incorrect PIN checks | Wait before another attempt |
| --- | --- |
| 1–4 | No delay |
| 5 | 1 minute |
| 6 | 5 minutes |
| 7 | 15 minutes |
| 8 | 1 hour |
| 9 or more | 24 hours after each failure |

The signer reserves a valid-format attempt before checking the PIN.
Interrupting a check can cost an attempt. Waiting allows the next attempt.
Only a successful PIN check resets the counter. Restarting the app, changing
tabs and copying the same file preserve the delay. An enrolled Device can
authenticate independently during a pause.

The delays depend on the local clock and stored state. Someone controlling
the OS may change the clock, restore older records or read secrets. Someone
who obtains the vault and both local protection records can try guesses
offline. Choose a longer random PIN where practical.

## Set up or remove Device unlock

Finish any live link first. Anyone able to pass the system prompt for your
OS account can open an enrolled vault.

1. Select the file, then **Device → Set up device unlock**.
2. Enter the current vault password or PIN and choose **Enable device unlock**.
3. On the Device tab, choose **Use Mac authentication** or **Use Windows Hello**. Complete the system prompt. Cancelling leaves the vault locked.
4. To remove access, choose **Device → Remove device unlock**, confirm the current password or PIN and choose **Confirm removal**. Do this before discarding the last copy of the file.

Enrollment leaves the original password or PIN usable. Removal affects
identical copies under the same local registration. It cannot retrieve a key
that was already disclosed. Deleting the vault alone can leave local records
behind.

| Platform | PIN credential store | Device unlock |
| --- | --- | --- |
| macOS | Keychain | The provisioned release app uses Mac authentication. macOS decides whether to offer Touch ID or your Mac password. The default Cargo build supports Password and PIN. |
| Windows | Credential Manager | Requires a compatible Windows Hello credential. Windows controls which authentication methods it offers. Unsupported credentials fail enrollment. |
| Linux | Secret Service with an accessible collection | Use Password or PIN. |

## Inspect the implementation

- [Vault format](../src/vault.rs) uses `ANONKS01` for portable files and `ANONKP01` for bound PIN files. Both derive a 32-byte key with Argon2id using 64 MiB, three passes and four lanes. A bound file needs a separate random 32-byte secret in addition to the PIN. The file alone has no PIN-only verifier.
- [PIN storage](../src/unlock/pin.rs) keeps a local key under `pin-v1` beside the [Vaults folder](vaults.md#where-the-app-looks). The OS credential store holds an encrypted record containing the binding secret, failure count and retry deadline. The encrypted vault's SHA-256 digest identifies the registration. Both local records are required.
- [Mac authentication](../src/unlock/macos.rs) stores a copy of the file key in a non-synchronizing Data Protection Keychain item with user presence required on read. [Windows Hello](../src/unlock/windows.rs) uses a dedicated credential to derive a wrapping key for the encrypted file key under `hello-v1`. Both paths rely on the operating system.
- [Unlock handling](../src/unlock.rs) checks the selected file again before opening it. A cancelled prompt cannot later approve a request. Use **Lock** or Escape before leaving the computer. A change of window focus alone leaves the session open for system dialogs.

See [release limitations](release-findings.md) for the scope of platform testing.
