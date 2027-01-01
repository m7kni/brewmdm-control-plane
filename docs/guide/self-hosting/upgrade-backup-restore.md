---
kind: guide
reader: operator
---

# Upgrade, back up and restore

Before changing the server image, make sure you can restore the previous installation.
The safest way to estimate downtime is to time the whole procedure on an isolated copy.

For a disposable Compose installation, use the [backup, restore and upgrade commands](compose-recovery.md).

## Run a retained installation

Use an image with the embedded console and pin it by digest. See [release images](../../release-images.md)
for verification and registry retention. Keep the image used for recovery available independently of a
moving tag or registry cleanup. The [disposable local stack](../../local-control-plane.md#1-start-a-disposable-local-control-plane)
is a development reference, not a deployment template.

A single node is the default. To run several nodes on one database, set them up as in
[run more than one node](high-availability.md). Never point a separate copy of the server, such as a
rehearsal or an old host, at the live database.

## Upgrade by moving forward

For one server, plan downtime from stopping writers until the checks in step 4 pass.
If several nodes share the database, stop them all for a coherent backup.

Before upgrading, update custom-role API clients to accept the `inUse` field on
each role and the `prerequisites` field in the catalogue response. Handle
`custom-role-invalid-name` and `custom-role-invalid-permissions` as well as
`invalid-request` for HTTP 400. Handle `custom-role-name-in-use` and
`custom-role-limit` in place of `custom-role-conflict`, and
`custom-role-retired` as well as `custom-role-stale`, for HTTP 409. Clients that
require the earlier response shape or error codes can fail to read roles or
handle a refusal after the upgrade. See the server's OpenAPI document for the
current schemas.

1. **Rehearse on a separate restore.** Record both image digests and source revisions.
   Compare the releases' configuration, the [PostgreSQL prerequisites](requirements.md#postgresql)
   and the numbered SQL files in `db/migrations` between those revisions. Check for
   [steps that require preparation](../../server-operations.md#before-crossing-migrations-306-and-307).
   If crossing migration 333, review its [command history changes](../../server-operations.md#migration-333-command-history-contracts).
   Follow the stopped procedure if you are [crossing migration 323](#convert-to-role-assignments),
   [moving from release B to multiple roles](#enable-multiple-role-assignments) or
   [expanding Admin access](#expand-admin-access).
   Start the isolated copy with the **old** image and verify it first. Keep real devices
   and outbound delivery away from the copy. Time the backup, upgrade, checks and restore
   separately. Allow time for a restore in the maintenance window.
2. **Stop and back up.** Record a few device names, inventory counts and package versions
   to compare afterwards. Stop the server, other writers and automatic restarts. Leave
   PostgreSQL running for a logical dump. Record the [checkpoint](#read-the-committed-checkpoint).
   Keep the database, package files, matching image, configuration and escrowed keys together
   as [one recovery point](#back-up-the-whole-recovery-point). Keep the original intact.
3. **Start one copy of the target image.** With its intended environment, run
   `brewmdmd recovery-check --config-only` first. Expect `database not checked`.
   Stop on a refusal. Start normally with the same origins, database and stored keys.
   Startup applies the embedded migrations from the recognised checkpoint before serving.
   A full `recovery-check` with the target image can reject the old checkpoint until this finishes.
4. **Verify before reopening.** Confirm the running image digest. Request `GET /readyz`
   through the public HTTPS origin and wait for HTTP 200 and `{"status":"ready"}`.
   Check the committed digest again and run `brewmdmd recovery-check` with the target image.
   Expect verification of the schema marker, public origin and recorded keys. Sign in as
   the same Owner. Compare **Devices > All devices** and representative inventory, open a
   retained package and check recent activity. Resume traffic and confirm a fresh check-in.
   Keep the backup until you have verified the new installation.

### Read the committed checkpoint

Run these read-only queries in the application database with the migration login. Record the
output before and after the upgrade and after any interruption. For Compose, open the SQL
prompt with `docker compose exec postgres psql -X -U brewmdm_migration -d brewmdm`.

```sql
SELECT digest, applied_at
FROM public.brewmdm_schema_state WHERE singleton;

SELECT id, to_digest
FROM public.brewmdm_schema_migrations ORDER BY id DESC LIMIT 1;
```

Compare the first digest with `db/schema/schema.sha256` at the target image's source revision.
The second query shows the last recorded migration and its destination. A new image can
use exactly the same schema. In that case the digest and last migration stay unchanged.
If the marker is absent or the history looks inconsistent, check that you connected to
the intended database and selected the right image. Keep the stored history intact.

### How long to allow

Use your rehearsal on comparable storage and data. Device count alone cannot predict the
time to rewrite a table, acquire a lock or restore a dump. In the
[exported logs](../../monitoring.md#refused-configuration-and-startup-observations), find
`brewmdmd schema application`. Compare `schema.before`, `schema.after` and `schema.steps`.
The server measures the migration in `schema.duration_seconds`. Time the start through
HTTPS readiness separately, including the rest of startup. A running container can still
return a proxy error while you wait.

For example, migration 315 lets the server recognise the Linux formula reader and
records why a software operation is waiting. In one isolated rehearsal on PostgreSQL 19
with 1,000 synthetic device records and empty package stores, that step took 58 ms.
Starting the replacement container through the first successful readiness probe took
4 seconds. Restoring the database and package directories took 8 seconds on an already
running database server. These measurements describe that rehearsal only.

The default limits are 5 seconds per lock wait, 60 seconds per statement and 120 seconds
for the whole migration attempt. They bound different work. Do not add them together or
use them as a downtime estimate. Review the
[migration interruption budgets](../../server-operations.md#migration-interruption-budgets)
if the rehearsal reaches a limit.

### If startup stops

Keep traffic off and pause automatic restarts. Check the exit status and the exported
`brewmdm.refusal` log for `brewmdm.step=schema`, `error.type` and `error.action`.
Container logs can be empty. A killed process may have sent no final event. Wait for
the previous database transaction to finish and read the checkpoint again.

| What you see | What to do |
| --- | --- |
| The original digest | The interrupted transaction left no committed change. Check for a competing upgrade or long transaction, resolve the refusal and restart the same target image. |
| An intermediate digest | Some migrations commit separately. Any unfinished transaction rolled back with its ledger entries. Correct the cause and restart the same target image to continue from the committed step. |
| The target digest, but no readiness | The database is already at the target. Check the [other startup dependencies](first-start.md#when-it-does-not-start) and the matching configuration. |
| `schema.incompatible` or an unknown digest | Stop. Identify the image that last wrote the database and check its migration history. Use a compatible image or restore the matching backup. |

Never edit a digest, run migration SQL by hand or reset a retained database.

### Go back to the previous image

Stop the new server and keep its database and files isolated. An older image will refuse a
schema beyond its migration chain. To return to the pre-upgrade state,
[restore the whole recovery point](#restore-before-reconnecting-the-fleet) into a separate
empty database and file store. Use the old image and matching configuration for both
recovery checks. Verify readiness, Owner sign-in and the saved records before redirecting
traffic. Account for writes and device actions since the backup first. Replacing the image
alone cannot undo those changes. The [access conversion](#convert-to-role-assignments)
limits when you can restore the old state. After the
[multiple-role upgrade](#enable-multiple-role-assignments) or the
[Admin access expansion](#expand-admin-access) commits, repair forward.

## Convert to role assignments

Migration 323 is the release B access conversion. It requires downtime on every node.
Do not use a rolling upgrade. Rehearse the whole procedure on an isolated restore and
allow time for the comparison and a possible restore, not only the migration itself.

1. **Review access on release A.** As an Owner, open **People and roles > Upgrade access**
   while the predecessor is still running. Review limited people, including empty scopes,
   disabled people and permanently removed people under **Other limited people**. A plan is
   required even if the only limited people listed are permanently removed. A dormant limit
   on an Owner or a person without a role grants nothing and is discarded during conversion.
   Resolve any directory role with no matching winning mapping before proceeding.
2. **Resolve conflicts and confirm any required plan on A.** Give each limited Admin who
   has not been removed either fleet-wide Admin or a narrower role with the same device
   limits. For a locally managed person, the **Limited administrator** custom role retains
   the eligible capabilities. Review the dropped capabilities listed on the page. For a
   directory-managed person, change the mapping in **Settings > People and roles > Authentication** instead of
   assigning a local role. Split directory groups if their members' current device limits
   cannot be reproduced by the winning mappings. Confirm the required plan as an Owner after
   resolving the blockers. Confirming the plan does not itself change live access. If the
   inputs change after confirmation, review and confirm the current plan on A again. The
   temporary page and plan API are not available in B.
3. **Stop and take a fresh backup.** Record the role, its source and device coverage for each
   person after resolving the plan. Protect this record as you would the backup. Pause
   directory synchronisation, writes and delivery. Stop every server and disable automatic
   restarts of the old image. Take a fresh
   [whole recovery point](#back-up-the-whole-recovery-point) from the stopped installation,
   and [verify that it restores](#restore-before-reconnecting-the-fleet) with the matching A
   image and configuration on an isolated copy before starting B.
4. **Start B on one node and verify before resuming delivery.** The conversion compares roles,
   sources, evidence and device scopes in both directions before commit, including fleet-wide
   people. Permanently removed people contribute only history. Compare every person's role and
   coverage with the A records on both the BrewMDM agent and Apple MDM channels. Check that the
   same device and enrolment records are reachable, not only that the totals match. Verify
   on the isolated rehearsal that interrupted device requests retry on both channels, that
   issued work keeps its receipts and that pending work still needs authorisation. During
   cutover, check for retry attempts while the fleet is fenced. Some people must sign in
   again. Check credential eligibility and pending work before restoring normal directory
   synchronisation and resuming delivery. Once you reopen traffic, verify fresh check-ins on
   both device channels.

**Update API callers for B.** Read the assignment and version from `GET /api/v1/access/users`.
Use `PUT /api/v1/access/users/{userId}/assignments` to send the role and scope together with
that version as `expectedVersion`. Use `POST /api/v1/access/users/{userId}/lifecycle` to
disable, reinstate or remove a person.
Calls to the old person PATCH and device-group-scope PUT paths no longer work. Check the
[access API reference](../../api/reference/access.md) before restarting integrations.

**If B refuses the conversion:** A missing, stale or conflicting required plan, an unresolved
limited Admin or unequal access stops the conversion without committing it. Keep B stopped
and [read the committed checkpoint](#read-the-committed-checkpoint). If it is still the A
checkpoint, restart the matching A image on the unchanged installation. Correct the problem in
**People and roles > Upgrade access**, confirm the current plan if required, then stop and take
another fresh verified backup before retrying B.

**If B commits but you need to recover:** Only before B's first operational write, you can
[restore the stopped A recovery point](#restore-before-reconnecting-the-fleet) with its matching
image and configuration. Confirm that neither traffic nor a background job has written operational
state. If any such write has occurred, or you cannot establish that no write has occurred, keep
the B data. Keep delivery fenced while you diagnose the refusal or mismatch and repair forward
on the B schema. Take a new backup of the B state and verify the corrected image against an
isolated restore before restarting normal delivery. Restoring A would erase
writes made since the backup and cannot undo work already done on devices.

## Enable multiple role assignments

Complete the release B conversion before moving to multiple roles. This is a
separate stopped upgrade. It uses the same schema but changes access on first
startup. Do not roll it out one node at a time.

1. **Review access on B.** As an Owner, open **Settings > People and roles > Release gains**.
   This projection shows the additional directory roles and device scopes that would
   take effect. Review the matching groups on the active connection and correct any
   unwanted access before stopping. The projection saves no plan and grants no roles.
2. **Stop every old server and worker.** Pause directory synchronisation, writes and
   delivery. Disable automatic restarts and take a fresh
   [whole recovery point](#back-up-the-whole-recovery-point) while the installation is
   stopped. Verify the restore with the matching B image on an isolated copy.
3. **Start one node on the multiple-role release.** It applies all matching directory
   roles from stored memberships before serving or starting workers. You do not need
   a new sync, a setting or an approval. The assignments, the audit event and the
   completion record commit together under the startup lock. Restarts do not apply or
   record the gains again, even if audit retention has removed the event.
4. **Verify access before reopening.** In **Settings > People and roles**, compare the
   gains on **Release gains** with the B projection. In **People**, verify the roles,
   sources and device scopes of people who matched more than one group. Check that
   sessions and credentials follow the resulting roles, and that pending personal
   work still requires current authority. Start the remaining nodes on the same image.
   Resume synchronisation and delivery only after the checks pass. The projection for
   the separate Admin expansion does not grant those rights.

**If startup fails:** Keep traffic and delivery fenced. The schema checkpoint cannot
show whether this access change committed. After the startup transaction ends, check
for its completion record with the migration login in the application database:

```sql
SELECT applied_at FROM public.access_release_gains WHERE release = '09';
```

No row means this access transaction did not commit. Correct the cause and retry the
multiple-role image. A row means the change committed. Release B, including a B process
that had been waiting for the startup lock, now refuses to start with
`access upgrade requires a newer server` before serving, synchronising or changing
assignments. Keep B stopped. Back up the committed state and verify a corrected
multiple-role image on an isolated restore before resuming delivery. Do not remove
the record or replace the image with B to try to undo the change.

## Expand Admin access

Complete the multiple-role upgrade first. The Admin expansion is a separate
stopped upgrade. It changes access without changing the schema. Do not use a
rolling upgrade.

1. **Review the preview on the multiple-role release.** As an Owner, open
   **Settings > People and roles > Release gains**. Review the projected rights
   for local and directory Admins and their existing full agent credentials.
   If anyone should not have fleet-wide administration, change their local role
   or directory mapping before upgrading. The preview is read-only.
2. **Stop every old server and worker.** Pause directory synchronisation,
   writes and delivery. Disable automatic restarts. Take a fresh
   [whole recovery point](#back-up-the-whole-recovery-point) and verify its
   restore on an isolated copy with the multiple-role image.
3. **Start one node on the Admin expansion release.** Before serving or starting
   workers, startup records the gains and the completion record together with
   the audit event. Local and directory Admins and their existing full agent
   credentials get the added rights immediately. No sync, new credential,
   setting or approval is needed. Restarting does not record the gains again,
   even if retention removes the audit event.
4. **Verify access before reopening.** Compare the recorded **Release gains**
   with the preview. In **People**, check that existing directory assignments
   and their scopes are unchanged and that Admin is fleet-wide. On the
   rehearsal installation, sign in as an Admin and use
   [Configuration > Commands](../identity/console-access.md#use-saved-homebrew-checks)
   to verify the saved-check controls. Check that an existing full Admin agent
   credential can use its issuer's expanded rights but cannot change an Owner
   or take a person-only action. Start the remaining nodes on the same image
   before restoring synchronisation, traffic and delivery.

**If startup fails:** Keep traffic and delivery fenced. After the startup
transaction ends, check the completion record with the migration login in the
application database:

```sql
SELECT applied_at FROM public.access_release_gains WHERE release = '10';
```

No row means the Admin expansion did not commit. Correct the cause and retry
the target image. A row means the expansion committed. The preceding image
now refuses to start with `access upgrade requires a newer server`, even if
the schema digest is unchanged. Keep older nodes stopped. Back up the committed
state and verify the corrected image on an isolated restore. Do not remove the
completion record to try to undo the change.

## Retired enrolment records

Two releases retire signed enrolment preparation, repair and response signing. Check these
counts while the old tables still exist.

```sql
SELECT
  (SELECT count(*) FROM public.preauthorized_enrollment_repair_links
   WHERE old_endpoint_id IS NOT NULL) AS live_repairs,
  (SELECT count(*) FROM public.preauthorized_enrollment_repair_links) AS repairs,
  (SELECT count(*) FROM public.preauthorized_enrollment_prepare_outcomes) AS outcomes,
  (SELECT count(*) FROM public.preauthorized_enrollment_response_signing_keys) AS signing_keys;
```

1. **Switch the readers.** Run a server version that has applied migration 316 and reads repair
   pins from the successor authorisation. [Read the committed checkpoint](#read-the-committed-checkpoint)
   and confirm the latest migration ID is `316`. Check that every node runs the same image
   digest. Positive counts do not block this release. Only `live_repairs` affects erasure.
   The database refuses to erase a device while a repair link still points to it. If that
   count is positive, review those links with your database administrator before planning
   any affected erasure.
2. **Remove the empty tables.** Confirm every node has switched. An earlier node still queries
   the tables while draining. Repeat the check and verify a protected backup. Migration 317
   requires `repairs`, `outcomes` and `signing_keys` all to be zero. The repair total includes
   historical links. If any total is positive, keep the older version running, export the rows
   into the protected backup and ask your database administrator for help before retrying.
   The migration refuses the upgrade without removing data. Keep sealed signing material
   inside the protected backup. Do not clear the tables to force an upgrade.

One-device and reusable tokens still work through the claim route. The server keeps their
authorisations, usage and audit records.

## Upgrade several nodes

Use this rolling procedure only when the target release does not require a stopped upgrade.
Stop every node when you [cross migration 323](#convert-to-role-assignments),
[move from release B to multiple roles](#enable-multiple-role-assignments) or
[expand Admin access](#expand-admin-access).

For a rolling upgrade, a newer node takes over from the older ones, and the older ones stop themselves.
There is a short window in which some requests can fail.

1. Do step 1 above. If you need a backup that is coherent with the stored files, stop every node to take
   it: a backup taken while nodes run is not one.
2. Pin the new image by digest, and use that same digest for every node. Check the
   [connection budget](high-availability.md#connection-budget) for old and new nodes running together.
3. Set your supervisor to start the new digest the next time each node starts. An older node that leaves
   exits with status 1, and the old image does not start again on the migrated database.
4. Start one node on the new image. It migrates the database before it serves.
5. If the release changed the database, every older node notices within about 10 seconds that the new node
   is serving. It fails its readiness check, keeps answering for the drain time and stops. The older nodes do
   this at about the same time, so the new node must be able to carry the whole fleet.
6. If the release did not change the database, the older nodes keep running. Replace them one at a time.
7. Check that **Settings > System** shows every node on the new release, then do step 4 above.

What can fail during the window:

- From the migration until the older nodes stop, a request that reaches an older node can fail if it uses a
  table the release changed. Requests can also wait while the migration holds a lock. See
  [migration 320](../../server-operations.md#migration-320-profile-movement-records) for its effect on MDM work.
- A request still running when an older node stops can be cut off.
- If the new node migrates the database and then does not serve, the older nodes keep answering requests but
  stop the scheduled work. Fix the new node or start another one on the new image. The older release cannot be
  started again on that database.

Going back needs the backup, as it does for a single node.

## Back up the whole recovery point

A PostgreSQL backup is necessary, but it cannot recover an instance on its own. Take a coherent
set rather than independently taking the newest copy of each part. When taking a pre-upgrade
backup, keep writers stopped while collecting the database and stored files. With several nodes, that means
every node.

- **Database state:** Preserve application data, the schema digest and the migration ledger.
  Record how to restore the database logins, ownership and grants as well; a database-only
  logical backup does not carry cluster logins. Keep the backup encrypted and access-controlled.
- **Files:** Keep any locally stored endpoint update packages and signed package catalogue bytes
  on durable storage. Back them up with the database, which keeps the records that refer to
  them but not the package bytes. A replacement container does not carry over files from the
  old container's writable layer. If the packages are in a bucket, back up the bucket instead. A
  restored database still names that bucket, so a rehearsal reads from it and can add packages to it.
- **Custody:** Independently escrow versioned key material and other secrets needed to open or
  operate this instance. Keep the exact versions referenced by retained backups, not just the
  currently active keys. If MDM is configured, see [push custody](../../mdm-push-custody.md#backup-and-recovery-contract)
  and [SCEP bootstrap](../../mdm-scep-bootstrap.md) for which identities must survive and why the
  SCEP root stays offline. An [external enrolment CA](external-enrolment-ca.md) is backed up at that CA.
  The database holds only the connection to it, sealed under the data-encryption key.
  Take a new backup after you change the [policy signing key](../../backup-and-restore.md#policy-signing-key).
  An older backup does not hold the new key, so agents that enrolled under it would get no policy after a restore.
- **Runtime context:** Record the image digest, configuration, origins and secret references that
  go with the backup. Keep that record free of secret values. Store protected copies away from
  the application host so the same loss cannot remove both the instance and its recovery set.

## Restore before reconnecting the fleet

Restore to a separate database and file store first. Provision the database logins before
restoring ownership and grants. Restore file permissions and reconnect the matching custody
before starting the matching image. Run [the offline checks](../../backup-and-restore.md)
with the image that wrote the backup. Use `recovery-check --config-only` before the
database is available and `recovery-check` after restoring it. A newer image may expect
a different schema. Keep fleet traffic and outbound delivery isolated while
checking the copy. Do not point the copy at the live database or let a rehearsal send work
to the real fleet. A restored copy also holds the connection to any
[external enrolment CA](external-enrolment-ca.md): block the copy from reaching it, so that a rehearsal
cannot request real certificates.

An archive listing or checksum verifies part of the backup, not recoverability. In a rehearsal,
check readiness and the schema checkpoint, read representative records, and verify that the
package bytes and protected records can be opened. For MDM, verify that the restored push identity
can be loaded with the same topic and that the issuing identity still chains to the expected SCEP
root. Loading those identities is not proof of Apple push or device check-in.

Before making a restored instance authoritative, account for what happened after the backup.
A restore does not undo work already done on devices, and it can lose records of later approvals,
revocations or queued work. It also loses the record of certificates that an external enrolment CA issued
since, so [compare that CA's list](external-enrolment-ca.md#revoke-and-reconcile) with your enrolments.
Reconcile those changes before resuming delivery. Keep the failed
instance isolated and retain its data for comparison. Resume traffic on the original origins
only when the restored instance is the sole authority, then check fresh device observations
rather than relying on reports restored from the backup.

## What is lost if a secret is lost or regenerated

Regenerating a key against a database that already holds data sealed under the old key makes that data
permanently unreadable. Generate each key once, at install, and escrow it before first use. Never
"fix" a startup refusal about a key by generating a new one.

| Item | Where it matters | If it is lost or regenerated |
| --- | --- | --- |
| Data-encryption wrapping key (and previous version while rotating) | Seals the data-encryption keys that protect stored credentials, including the push key | Everything sealed under it is unrecoverable. The server refuses to start on a mismatch. |
| Policy wrapping key | Seals the key that signs each agent’s policy | Agents get no new policy. The server starts and logs the setting, and `recovery-check` fails. Restore the original value for all agents. See [the policy signing key](../../backup-and-restore.md#policy-signing-key). |
| SBOM attestation wrapping key, source ID and reference | Signed SBOM export | Earlier attestations cannot be opened or verified. |
| Mail quota key | Per-recipient send quota | Every recipient's quota starts again. This is the least harmful loss. |
| Sign-in attempt key | In-flight sign-in and step-up attempts, and the stored sign-in trust binding | Sign-in stops until you run the [binding change procedure](../../operator-guide.md#oidc-startup-binding). |
| [Pre-authorised enrolment lookup key and version](../../operator-guide.md#pre-authorised-enrolment-custody) | Lookups for enrolment tokens, including Linux tokens | Restore every referenced key version. Even a spent token can prevent startup if its version is missing. |
| Asset keyring | Credential assets served to devices | Stored credential assets cannot be opened. Keep the previous key until every envelope is rewrapped. |
| Push private key and certificate (sealed in the database) | Waking enrolled devices | A replacement certificate can have a different topic, which orphans every enrolled device. See [push custody](../../mdm-push-custody.md#backup-and-recovery-contract). |
| SCEP issuing key | Issuing and renewing device identities | No further issuance. Escrow a recovery copy. |
| External enrolment CA challenge (sealed in the database) | Requests to your own CA | BrewMDM cannot show it. Set a new one at the CA and enter it in the console. Installed identities keep working. |
| SCEP offline root key | Issuing the next intermediate | A trusted successor cannot be issued, and every device must re-enrol. Keep it offline, never on the server. |
| Apple Business API key file | Organisation device reads | Apple shows the key once. Revoke the API account's key and create a new one, then stage a new version. |
| ADE token decryption private key | Opening each yearly token download | Console setup seals this key in the database. Restore the database and its wrapping keys together. If you decrypt tokens outside BrewMDM, restore that private key from its separate backup. |
| ADE server token | ADE sync | Restore the sealed token with the database. Check the service and expiry under **Manage ADE token** before downloading a replacement. A download can invalidate the current token. |
| Identity provider client secret | Sign-in | Create a new secret at the provider and rotate custody with the binding change procedure. |
| TLS certificates and keys | Browser and device connections | Reissue. Nothing sealed depends on them. |
