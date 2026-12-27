---
kind: guide
reader: operator
---

# Back up and restore a self-hosted instance

Keep a complete PostgreSQL dump, including the instance identity, schema ledger,
and key checks. Do not export just selected application tables. Save the image
revision, the database role and access configuration, the public origin and
identity provider configuration, and any files the instance serves from outside
PostgreSQL, such as endpoint update packages and deployment-managed assets.
Include the TLS and Apple MDM certificate chains and their private key custody
where your deployment uses them.

Back up the matching deployment secrets separately from the dump, in a protected
secret store. Keep the data, policy and SBOM wrapping material, OIDC client secret
and attempt key, mail quota key, and any configured enrolment lookup keys. Keep
their references and versions, including previous versions the restored data
still needs. A database dump contains sealed
data, not the keys needed to open it. A key-check row detects a mismatch; it
cannot recover a lost key. The OIDC attempt key protects short-lived sign-in
and step-up attempts. The active OIDC trust binding checks it separately.
To change that key, use the [OIDC startup binding](operator-guide.md#oidc-startup-binding)
preflight and apply procedure; a normal restart does not replace the binding.

For deployments that use Apple Business, restore the custody mount and the
private key file matching the saved version before starting the server. See
[Apple Business connection](operator-guide.md#apple-business-connection).

Before starting PostgreSQL on the recovery host, use the matching server image
and restored runtime environment to run `brewmdmd recovery-check --config-only`.
Verify the dump and image against the checksums you saved. In a
[Compose lab](guide/self-hosting/compose-recovery.md), use the restored `.env` and
the matching local image to check the configuration before starting PostgreSQL.

```sh
docker compose run --rm --no-deps --pull never -T control-plane recovery-check --config-only
```

This checks the same environment inputs as serving, including required OIDC
trust and mail quota custody. It does not start the server, contact PostgreSQL
or the identity provider, check mounted files or compare keys to stored data.
Stop on a refusal. If the matching release predates this option, do not swap
images to run it.

Stop the server and its writers before restoring. Restore the dump into the
prepared database with the expected roles, using the matching server image and
inputs. Then run `brewmdmd recovery-check` without the option, while the
writers are stopped. It checks the serving environment again before opening
PostgreSQL, then reads the release's schema marker, the public origin and the
durable key checks. If an agent origin is already bound, the
check applies the same origin rule as serving startup without changing the
binding. If an Owner sign-in binding is installed,
it checks that binding against the configured inputs without contacting the
provider. Supply the same provider configuration used for serving.
It does not migrate the database, update the binding or check external package
files. After it passes, start the service and read a known managed record in the
console. Check any packages kept outside the database separately.

Use the same deployment keys for operator commands that write to that database.
If a check fails, leave it stopped and find the inputs that belong to that
backup. Do not replace or delete check rows to get it running. If an older dump
has no enrolment lookup or mail quota key check, startup records the configured
key without verifying it against old rows. Use the keys that belong to the backup even when there is no check. Startup
still verifies any stored data-key envelope and refuses existing key mismatches.
If an older dump's envelope opens with the previous wrapping key, startup
records a check for that version. The configured current key is only a rotation
target until the envelope is rewrapped. The next startup or operator write with
that key can record its check once it opens the rewrapped envelope.
A restore does not check whether the dump is older than the one that was running.

A deployment preview made before the backup can be refused after a restore into a
new PostgreSQL cluster. Make a new preview, check it and publish that one.

## Policy signing key

The server signs every policy with a private key that it creates and seals under
`BREWMDM_POLICY_WRAPPING_KEY`. A Mac learns the public key when it enrols and refuses policy signed with
any other. **Settings > All settings > Policy signing key** shows each key, its fingerprint and how many devices
hold it.

- **Change key** creates a new key for Macs that enrol from then on. Enrolled Macs keep the key they hold
  and still get new policy. No released agent can move to a new key yet, so a change does not
  recover from a stolen key. Take a backup after each change.
- Under **Old keys**, whoever may retire a key can select **View** beside the device count to see
  which devices prevent retirement. Select a device name to open its record. Use **Next page** and
  **Previous page** to check the rest. The list covers every platform, including Linux. A device appears once per key,
  even if both its agent and script runner hold it.
- **Stop using this key** erases an old private key. The server checks again and refuses while any
  active device holds the key. Its agent would stay on its last policy for good or its runner would
  get no more scripts. Once no device holds a key, you can stop it even if the server cannot open it.
- **Replace lost key** appears only when the server cannot open the active key. Restore the right wrapping
  key first: that repairs every Mac. To confirm, type the number of Macs on every key that the server cannot
  open, older keys included. After a replacement, each of those Macs keeps its last policy, and its
  installs, removals, scripts and remote operations stop. New operations and commands leave those Macs out
  and name them.
- **After a replacement, keep the new wrapping key.** If you go back to the old one, the server cannot open
  the new active key or sign with it, and you must replace that key too, which leaves behind every Mac that
  enrolled on it. A Mac on an older key that opens again is no longer left out. Until it next fetches its
  policy, work that names it is refused with a conflict.
- **A script runner on a lost key gets no scripts.** The Mac's device page says so under **Script readiness**.

To move an agent to the new key, uninstall it, enrol the Mac again, then revoke the old record. Without the
uninstall the agent refuses the new key. To move only a script runner, see
[Managed scripts](device-administration.md#managed-scripts). The server goes by the runner's last report, however old it is, so a
Mac that is switched off still counts. For a Mac that will never come back, open its device page and choose
**Revoke device authority**. A revoked Mac no longer counts.

Only an Owner can make these changes, after a fresh confirmation. Each one is in the audit log.

The server also sends the active public key to each Mac it manages, in the profile
`app.brewmdm.agent-trust`. A Mac gets it when it has a linked agent or is in an automatic rollout group,
and again after a change of key or a new MDM enrolment, even if it has since left the group. The profile
stays on the Mac: BrewMDM refuses to remove it, and no other profile may use its settings. The script runner
takes the key from it. The rest of the agent ignores it until a later release. For Macs that another
management server manages, use **Download trust profile** on the same page and replace it there after each
change.

## Rotate the data-encryption wrapping key

Every running server opens the same stored envelope, so it moves to a new key only when every live
server holds that key.

1. Give each server the new key with a higher `BREWMDM_DEK_WRAPPING_KEY_VERSION`, and the old key and
   version as `BREWMDM_DEK_PREVIOUS_*`. Use the same new key on every server: only its version is
   compared between them.
2. Restart the servers one at a time. A server started alone moves the envelope as it starts. With
   others running on the old key, it leaves the envelope alone and logs that it is waiting.
3. The server that runs the scheduled work moves the envelope about 30 seconds after the last server
   without the new key has stopped.
4. Keep the previous key on every server until the envelope shows the new version:

    ```sql
    SELECT wrapping_key_version FROM instance_dek_envelopes;
    ```

    Then remove `BREWMDM_DEK_PREVIOUS_*` on a later restart. Keep the old key in escrow for as long as
    you keep backups taken under it.

A server that holds only the old key does not start once the envelope has moved. Operator commands
that open the envelope follow the same rule as a starting server.
