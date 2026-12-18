# Activity

**Approved means this signer generated a reply.** Check your wallet for
delivery, submission and settlement before trying a payment again. Activity
cannot recover a lost reply, send a signature or check a balance.

Unlock a vault and choose **Activity** on Home. Recording starts enabled and
keeps the latest **200 outcomes** for that encrypted file under this OS user.
The signer does not import earlier transactions from your wallet or a network.

## Check a recent decision

**Recent activity** shows up to three public or private transactions,
bundles or delegations, newest recorded first. A rejected payment can
still display its requested amount. Check the badge. Select a row for
the full saved summary or **View all** to include other requests such as
account sharing, sign-ins and message signatures.

| Status | What the signer observed |
| --- | --- |
| **Approved** | A reply was created. The badge identifies what happened with **Signed**, **Shared**, **Exported** or **Authorized**. |
| **Rejected** | You chose **Reject**. |
| **Cancelled** | A review ended without a decision, for example when the vault locked. |
| **Expired** | A deadline passed during review. |
| **Blocked** | A file, pasted request or Secure transfer failed validation. Only its time, route and outcome are retained. |
| **Failed** | An error occurred during approval. |

For a [live link](direct.md), leave the signer open while the requesting
wallet collects an approved signature. An approval can be recorded even
when delivery or saving a reply fails.

## Find a request

Select the search field or press **⌘ F** on macOS or **Ctrl F** on Windows
and Linux. Search and filters work together across the full saved list.
Use **Older** and **Newer** to move through eight matches at a time.

| To find | Try |
| --- | --- |
| A public address | Enter part of a sender, recipient, spender or contract address. The matched field can identify which role it played. |
| A particular review | Enter its request fingerprint. This identifies the original request bytes. |
| A signed public transaction | Enter the signed transaction hash. This identifies the signed transaction bytes. |
| A date or range | Type a UTC date such as `2027-01-15` or open **Any date**. Presets include today in UTC. **Custom range** includes both endpoints and allows an empty start or end date. |
| An outcome | Choose an option under **All statuses**. Select **Approved** for every generated reply, or search for a specific badge such as `Signed`. |
| A request type or network | Enter a title such as `Token allowance` or a network such as `Ethereum`. |

Hex searches ignore case, a leading `0x` and spaces between groups.
Expand a result to compare the **full** fingerprint or hash. The client
name is an unverified claim. Times come from the computer's clock.

In this example, the same address appears in three requests. **Approved**
and **Today** narrow the results to a single payment.

<img src="ux/activity-search.png" alt="A synthetic address search filtered to one approved payment today, with the recipient field matched" width="540">

**×** clears the search text. **Reset** removes all filters. **Refresh**
rereads the local list after a change in another window. Leaving Activity
or locking the vault discards your search.

## Export CSV or JSON

**Exports are unencrypted.** Anyone with the file can read the included
addresses, amounts, identifiers and times. Choose a private, unsynced
location. Clearing the local list leaves exports and backups intact.

1. Choose **Refresh** if another window has recorded activity. Apply any search or filters.
2. Choose **Export**, then **CSV** for a spreadsheet or **JSON** for structured data.
3. Confirm the count. **Filtered results** includes matches from every page. **All activity** includes the entire saved list even when filters are active. With no matches, you can still explicitly select the full list.
4. Select **Save CSV** or **Save JSON** and pick a new filename. The signer refuses to overwrite existing files. **Cancel** leaves the list unchanged.

<img src="ux/activity-export.png" alt="Export preview with three matching requests selected for JSON, compared with six saved requests in total" width="480">

Both formats preserve recording order. A row includes a UTC timestamp,
outcome, badge, title and route. Where available, it also includes request
type, network, client, identifiers and selected public details. Compare
`step_count` with the length of `steps` to see how much detail was retained.

- **CSV** uses UTF-8, a header and one row per request. The `steps` column holds JSON. Missing values are blank. Some cells have a leading apostrophe to reduce spreadsheet formula interpretation. Import identifiers as text to preserve leading zeros.
- **JSON** uses an array of objects with structured steps and `null` for missing fields.

## Pause, clear or move a vault

- **Pause** keeps existing entries. **Resume** records future decisions. Reviews skipped during the pause cannot be added later.
- **Clear history → Confirm clear** removes every local entry for the file, including entries hidden by filters. A paused list stays paused. Clearing cannot revoke a signature or viewing access.
- Renaming a vault or making an exact copy shares the same history and recording preference on this computer under the same OS account. Switching [unlock methods](unlock.md) leaves the list intact.
- A freshly restored vault or a new PIN-protected copy starts with an empty list and recording enabled, even if the address matches. Moving a vault alone to another computer leaves Activity behind.

## What stays on disk

The [summary builder](../src/history.rs) keeps up to eight steps for public
transactions, bundles and delegations. Each step has at most eight selected
fields plus its title and amount. Longer reviews can be abbreviated. Other
requests keep only a summary. Activity omits private amounts and recipients,
message bodies, raw requests, replies, signatures, viewing keys and unlock
secrets. You can search or [export](../src/history/export.rs) only what the
signer retained.

The [vault code](../src/vault.rs) derives a separate Activity key using
HKDF-SHA256 with the encrypted vault digest as salt. The [storage
code](../src/history/storage.rs) saves an authenticated, encrypted snapshot
under `history-v1` beside the [Vaults folder](vaults.md#where-the-app-looks).
The snapshot uses XChaCha20-Poly1305 and has a 2 MiB limit. A damaged
snapshot stays untouched.

**This record can be incomplete.** A crash or storage error can leave a
decision unrecorded. Unlock attempts, file read errors and invalid live-link
traffic have no entry. Someone with access to the OS profile can see file
sizes and modification times, delete a snapshot or replace it with an older
copy. Deleting the snapshot also removes its recording preference. A missing
entry cannot establish that a request was never approved.
