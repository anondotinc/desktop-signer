# Find, save and recover a vault

A `.anonvault` file holds encrypted key material for one selected account.
Give it a name you can recognize without revealing personal details.
Anyone who can see the locked screen can read the filenames.

## Open a saved account

1. Under **Vaults on this computer**, select the filename. Use **Next** and **Previous** for longer lists. To open a file elsewhere, select **Choose vault file**.
2. Check the selection. **Change file** returns to the list. Selecting a file alone never asks for a fingerprint or submits a password.
3. Choose your [unlock method](unlock.md) and unlock the vault.
4. Compare the full addresses on Home with an independent record of your account before you sign. A filename alone cannot establish who owns an account.

<img src="ux/vaults.png" alt="The locked screen lists three example vault filenames and offers Choose vault file for another location" width="540">

Locking keeps the selected file for this session. Quitting clears the selection.
The app reads the Vaults folder again next time. It keeps no separate list
of account names or previously opened paths.

## Create or restore an account

If you already have saved vaults, expand **Create or import another wallet**.

| Choose | What to do | What to keep offline |
| --- | --- | --- |
| **New wallet** | Generate 24 words. Write them down in order, hide the words, then re-enter them to check the backup. | All 24 words in order. The new account starts at index 0 with an empty BIP39 passphrase. |
| **Import phrase** | Enter the English recovery phrase, the original BIP39 passphrase if used, and the Anon account index. | The phrase, exact passphrase and index. A different passphrase or index can open a different account. |
| **Import EVM key** | Enter a 32-byte private key as 64 hex characters, optionally prefixed with `0x`. | The original EVM key. This import supports public-chain actions only. |

A phrase vault has both a public EVM address and a private RAILGUN address.
A request can also select a gas or stealth account for review. These
derived addresses do not appear as separate vault files.

On **Protect your vault**, choose how to unlock the file and save it.
The Save dialog suggests an unused name in **Vaults** when the folder
is available. You can choose another private, unsynced folder. The signer
refuses to overwrite a file.

**Finish the backup before leaving setup.** Generated words appear once.
The signer clears them after ten minutes without input on that screen.
Other setup screens have a two-minute idle limit. Minimizing the window
can discard unsaved setup. Keep recovery material separate from the vault
and never send it to a wallet as a request or reply.

## Where the app looks

Choose **What is a vault?** on the locked screen to see your folder.

| System | Default location |
| --- | --- |
| macOS | `~/Library/Application Support/AnonDesktopSigner/Vaults` |
| Windows | `%LOCALAPPDATA%\AnonDesktopSigner\Vaults` |
| Linux | `~/.local/share/AnonDesktopSigner/Vaults` |

The [file list](../src/vaults.rs) checks names and file metadata directly
inside this directory. It skips subfolders, links, unexpected file sizes
and names containing control or text-direction characters. It checks the
file format after selection and authenticates the contents at unlock.

If a file is missing, check its `.anonvault` extension and select
**Refresh**. If a selected file moved or changed, use **Change file** to
select it again. On macOS and Linux, the Vaults folder must be private to
your OS user. If the folder is unavailable, use **Choose vault file**.

## Keep a local copy of an external vault

Outside a live link, open the external file and tick **Save a copy in Vaults
after unlock**. The signer copies the encrypted bytes only after a successful
unlock. It reuses an identical file at a matching name or adds a number to
avoid replacing a different file. If the copy fails, check the warning on
Home. You can keep using the original.

The original still works. Under the same OS user on this computer, identical
copies share [Activity](activity.md), PIN attempts and any Device enrollment.
Copying a PIN vault to another computer leaves the required local records
behind. [Creating a PIN-protected copy](unlock.md#make-a-pin-protected-copy)
re-encrypts the vault and starts separate local records.

**A copy on the same computer can be lost along with the original.** If you
lose the file or the records needed to open it, restore from your offline
backup and verify the addresses. A restore creates a fresh file and does
not restore local Activity.
