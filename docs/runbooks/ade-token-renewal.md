---
kind: guide
reader: operator
---

# ADE server token renewal

Use this runbook when the console health strip says the ADE server token expires
within 60, 30, 14 or 7 days, or has expired. An Owner can renew in the console.
Operators can also import an already decrypted token on the host.

An expired token stops the local ADE sync and new ADE enrolments are refused until
a renewal lands. A device that is already enrolled keeps its management channel.

## Renew in the console

1. Open **Devices > Add devices > Automated > Manage ADE token** and confirm your identity if asked.
2. Choose **Renew token**. For a token previously imported with an external key, choose **Create instance certificate** instead.
3. Download the public certificate and upload it to the **existing** service in Apple Business. Downloading a replacement token can invalidate the current token.
4. Choose the encrypted `.p7m` file and select **Check token**. Verify the service ID and Apple Account before choosing **Activate token**.
5. Check the new expiry and sync ADE devices. If interrupted, reopen the drawer and refresh the status. Stopping setup cannot reverse changes made in Apple Business.

## Before you start a host import

- You need access to the host that runs the control plane, and the same Apple
  Business account that issued the current token. A token from a different account hint is refused
  unless you pass the acknowledgement flag below.
- Renew against the **existing** MDM server entry in Apple Business. A renamed
  server with the same server UUID is accepted. A different server UUID is not a
  renewal: it is refused, and replacing the server needs its own authorised
  source-change ceremony.
- The host command takes an **already decrypted** ADE server-token JSON file. It
  does not accept the encrypted file Apple provides and does not hold the
  decryption key. Producing the decrypted file is a separate credential-handling
  step; do it with the key custodian, and never in a shared shell or a ticket.
- The previous token must still authenticate, even if it has expired. If the old
  token was revoked, the account password changed, or the account left the Apple
  organisation, stop and escalate instead of retrying.

## Renew

1. In Apple Business, open the existing MDM server entry that this instance uses
   and download a new server token. Do not create a second server entry and do not
   reassign devices.
2. Put the decrypted token file on the host as a nonempty regular file of at most
   65,536 bytes, owned by the user that runs the import, with no group or world
   permissions, at an absolute, clean path with no symlink in it.
3. Import it by path, with the instance's application database role and wrapping
    key configuration (never the schema-owner role):

    ```sh
    brewmdmd mdm-import-ade /absolute/canonical/private/ade-token
    ```

    Success is silent. Never paste token fields into arguments, shell traces, logs
    or evidence.

4. If the import refuses and names a changed downloading-account hint, confirm the
   account change is intended, then rerun with `--acknowledge-account-hint-change`.
   There is no `--yes` or `--force`.
5. Remove the token file from the host once the import has succeeded, through the
   same credential-handling ceremony that supplied it.

## Check it worked

```sh
brewmdmd mdm-ade-account
```

The command prints only the server UUID and name and the exact token expiry. The
UUID must be the one you had before, and the expiry must be the new one. The
console health strip clears when the next alarm read sees the new expiry.

A successful import is not a successful fleet fetch. The import clears the active
ADE cursors, so the next scheduled sync starts from a full fetch. Confirm the
sync completes in the ADE devices list under **Devices > Add devices > Automated**.

## If the import refuses

| Refusal | What it means | What to do |
| --- | --- | --- |
| Stale import base | The stored token changed while the import ran, or the previous token no longer authenticates. | Rerun once. If it repeats, escalate; do not edit or delete token rows. |
| Different server UUID | The file is for another MDM server entry. | Download the token from the existing entry. A real server change needs its own ceremony. |
| Account hint changed | The downloading Apple account differs from the one on record. | Confirm the account change, then use `--acknowledge-account-hint-change`. |
| Quarantined row | A legacy row is held in quarantine and cannot be replaced by a fresh token. | Escalate. Do not edit the row, reset the database or read a historical token key. |

The five-minute operation bound and the five-second database lock bound do not
permit an automatic retry after an ambiguous commit. After any failure that did
not clearly roll back, run `brewmdmd mdm-ade-account` before importing again.

## Reference

The full custody contract, including what an import retains and what it never
changes, is the "ADE host token custody" section of the
[Operator guide](../operator-guide.md).
