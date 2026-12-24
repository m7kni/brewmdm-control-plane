# Retire local human authentication storage

This supplements the [OIDC design](https://github.com/m7kni/brewmdm-control-plane/issues/1656)
for #1670 (local authentication storage retirement). #1669 (OIDC-only human sign-in) removes serving
authority before this work removes storage. Verify a protected database export before the destructive
migration.

## Status

The first three slices are done: the passkey ceremony, invitation, bootstrap command and authenticator-loss
recovery code and the WebAuthn library are gone, and transient retention no longer reads those relations.
Expired rows in them therefore stay until the drop. Every table, grant and audit value is unchanged. The
passkey list and revoke routes, the emailed sign-in link and attempt receipt packages, and every
statement that named an invitation, emailed link, recovery, bootstrap or credential revocation receipt
table are gone too; `TestRetiredLocalAuthenticationRelationsHaveNoReaderOrWriter` keeps it so. The
human-only protocol contracts, the magic-link quota surfaces and mail custody names remain.

The fourth slice is the destructive migration, `retire_local_sign_in_storage`. It locks the 24 tables,
refuses and changes nothing if any still holds a row, then drops them, their five routines and
`sessions.fresh_credential_id`. The cohort fence stops locking the FileVault challenge table, and that
table's registry row stays as history. The step needs a fresh verified backup and a repeat of the row
counts on each server first. A release with the code removal (#4700) runs on each server before the release
that carries this step.

The upgrade and recovery proof is two tests:

- `TestLocalSignInRetirementUpgradeAndRestore` fills a database at the schema before the step, then upgrades it
  in place and also upgrades a `pg_dump` and `pg_restore` copy of it. Both keep every row outside the retired
  tables and serve the same sessions, API credential, device, report contact and mail quota. `recovery-check`
  passes, a missing emergency claim is refused, and the repaired claim signs in. The older schema accepts the
  restored backup and refuses the upgraded database, so restoring the backup is the only way back.
- `TestRestoredBackupRefusesItsPreviewsAfterTheSignInUpgrade` upgrades a restored copy. The preview that came
  with the backup is refused, one made before a device change is refused, and a new one publishes.

Four things are outside them:

- **Matched image.** The tests run this build on the older schema, not the released image.
- **A real backup.** The data is synthetic.
- **A second PostgreSQL cluster.** The copy shares the fixture's cluster, so the test writes the higher
  transaction IDs that a restore would carry.
- **A real provider.** The claim comes from a fixture.

One restore of a real backup into an isolated cluster would cover the first three. The history listed under
"Qualification before the drop" is partly covered: there is no pending cohort publication, historic reveal,
CSRF case or audit rollback in the upgrade arm.

## Remove authority before removing data

Separate a human login from its historical actor. Only an active identity in the active OIDC namespace can start or renew a live browser session; step-up stays in that session. Revoke incompatible sessions and leave inactive local actors in place for historical foreign keys and display. Never link a local identity by email, promote one into the reserved Owner or move its tokens to another user. A valid machine credential retains its ID, scope and attribution where its original minter is still eligible. Reissue credentials with local-only minters through the normal elevated flow and switch clients explicitly. Do not apply this human-authentication retirement to enrolled-device sessions or credentials, MDM bootstrap, SCIM bearers, or one-use enrolment token storage.

Use the OIDC design's relation and route inventories as the deletion boundary. Remove local credentials, challenges, recovery codes, bootstrap and dev seeds, email sign-in, invitations, loss recovery, magic-confirm receipts and per-reveal challenges. Do not remove the shared cryptography, outbox, email delivery, audit, access control, device escrow or quota that uses the same infrastructure. Keep historic audit event types, actor references and reveal provenance interpretable. Narrow new writes without relabelling historic facts. Delete a positive-ceremony test only when the contract is gone; port its surviving security assertions before deletion.

## Dependencies that need explicit treatment

- **Transient maintenance.** `internal/maintenance/runtime.go` omits the invitation job, and `internal/retention/service.go` no longer runs the old WebAuthn, magic-link and loss-recovery queries in the bounded pass it shares with OIDC attempts and device retention. A missing retired relation would abort that pass, so do not add one back before the drop. Keep bounded, fair scheduling, unexpired attempts, browser and device expiry, quota pruning and historical invitation run records. Do not conflate this with `cmd/brewmdmd/receipt_maintenance.go`: the update-receipt pruner must retain its dedicated role and narrow `prune_mdm_update_latest_resolve_receipts` routine. It is not the retiring mail delivery pool.
- **Device work and fences.** Keep the `mdm_filevault_reveal_challenge_bindings` row and its key columns in `mdm_cohort_source_registry` as history-only metadata. Existing `mdm_cohort_source_movements` rows reference it by foreign key. They must still count when the publication fence checks what an older preview could not see. Do not delete, rewrite or filter these rows at retirement, or change when normal retention can prune them. When retiring the challenge table, remove only its live lock target from the latest definition of `lock_mdm_cohort_sources()`. Preserve the order, lock mode, privileges and movement guards of all remaining live sources. The registry check in `internal/mdm/cohort/sources.go` and its tests must distinguish the full registry from the live lock list: permit exactly this history-only entry without a live relation, and still reject missing or unexpected entries or lock targets. Fresh bootstrap must end with the same registry entry and live lock list as the upgrade.
- **Pending cohort publication.** `mdm_cohort_publications.credential_id` records historical proof and is read by pending materialisation in `internal/mdm/cohort/materialize.go` and `internal/mdm/cohort_authority.go`. Keep this opaque historical ID, never treat it as live authority or rewrite it to an OIDC ID. Before the drop, reconcile active heads with pending work backed by a local credential. Require a terminal disposition or separately approved re-publication under OIDC; do not auto-reauthorise, drop queued work, or undo already materialised effects. Qualify both histories and live OIDC publication after removal.
- **Directory and report mail.** `internal/oidc` projects a verified address for an already bound actor. `internal/report` uses that ciphertext and the same `user_email_identities` IDs from report schedules and queued digests. Preserve those IDs, foreign keys and ciphertext purpose. Retire unverified, changed or colliding contacts; an old queued digest must not follow the replacement. Exercise OIDC callback, the report recipient directory and the report outbox through the serving composition; distinguish this directory from SCIM provisioning, whose issuer scope, role loss and revocation also remain intact.
- **Quota and database roles.** Carry the exact existing versioned key material and instance ID into the mail quota binding. Do not rederive the instance ID, change the recipient derivation, replace either populated email counter table or reset its window. Qualify the same specific recipient bucket and account consumption after an actual send. `internal/quota` and `internal/httpapi` must serve the surviving OIDC surface and account usage without the retired magic request, magic confirmation or invitation acceptance entries. Update the closed OpenAPI shape, console decoder and fixtures together. Keep report dispatch on the application pool. Retire the separate legacy delivery pool, startup URL and its grants on surviving quota tables, not the application grants. Keep the historical role available to apply immutable history; remove its runtime login without affecting other databases.

## Qualification before the drop

Compare two isolated disposable databases on the exact candidate: a fresh bootstrap and a forward upgrade populated at the preceding digest. Use the real migration runner and a verified prior snapshot, then compare the effective schema and grants. Check relations, columns, FKs, CHECKs, indexes, routines, triggers, views, role and column grants, and also execute surviving routines whose SQL bodies can name a retired relation without a catalogue dependency. Apply one append-only fragment and matching immutable-chain step with snapshot and digest; do not alter earlier history or use a broad cascading drop. Check out the protocol revision actually consumed by the candidate. Coordinate the removal of human-only magic-link and invitation contracts and limits, and retired invitation fields in shared maintenance contracts. Keep OIDC, email delivery, device and shared maintenance bounds. Cut and repin a reviewed sibling revision only if there are real source removals, and regenerate all SQL, OpenAPI and clients from sources.

In the upgrade arm keep both local and OIDC actor histories, live and revoked tokens, device authority and state, a historic reveal and a pending cohort publication, retained audit, scheduled and queued reports, populated mail quota buckets, and expired and live maintenance records. Compare concrete keys, state, counts and attribution, not just table existence. Exercise retained routes with valid and invalid authority, including CSRF, expiry, revocation and audit rollback. Prove refusal of retired routes and payloads in the router and OpenAPI, including development configuration. Keep both named development-authentication guards and the ADE onboarding dark-route guard.

### FileVault movement across the upgrade

At the preceding digest, seed synthetic device and reveal custody and audit history. Create an unpublished cohort preview, then commit a later challenge-binding write that produces a real movement through the existing trigger. Before upgrading, record the preview ID, snapshot and expiry, the exact movement ID, source, operation, hashes and writer transaction ID, and the reveal audit and escrow references. Assert that the preview is unexpired and its snapshot cannot see that movement. Arrange the fixture so no other unseen movement explains refusal.

After upgrading, verify that the challenge relation is absent but the registry entry, movement foreign key and captured values are unchanged. Read back the same audit attribution, publication proof and escrow custody without revealing recovery material. Under the application role, run the real bounded pruner at read committed and verify that it acquires the exclusive retention lock and that the fixture page has room to reach the witness if eligible. While the preview is live, require that the exact witness remains and that the same pass removes an eligible control movement visible to every live preview. After proving stale refusal, let the preview expire and verify that the pruner removes that same witness by ID, again under the lock with enough page capacity after expired previews are processed. A zero count or a full page that cannot reach the witness is not proof.

Show that the live locks succeed and the real final fence refuses the old snapshot because of the retained movement, not expiry, authority failure or a missing relation. Assert that refusal commits no publication, audit or queued effects. Also show that a fresh preview can publish with eligible OIDC authority, and that a write to a remaining live source still fences an older preview. Run this future fixture in hosted CI: the superseded registry deletion must fail on the movement foreign key, and a fence that ignores the retired source must fail the stale-preview assertion.

### Recovery gate before retirement

Keep the matched image, configuration and protected database export described in the
[cutover witness](../runbooks/first-owner-bootstrap.md#cutover-witness). A logical restore may preserve
the bytes of `source_snapshot` and `writer_xid` without preserving what those transaction IDs mean
in the restored database. Matching rows or checksums do not qualify the publication or retention fence.

Before retirement, qualify one recovery path in isolation:

- **Transaction-ID continuity.** Prove that the restored database preserves the transaction-ID history needed to compare saved snapshots, recorded movements and new writers. With valid authority and a still-live restored preview, demonstrate that the real fence detects an unseen movement recorded before recovery and, in a separate case, one recorded after recovery. Prove normal retention with the same visibility rules.
- **No proved continuity.** The server now fails closed by itself. Publication and configuration withdrawal refuse a preview whose row was inserted below its own snapshot, which is what a restore into a cluster with a lower transaction-ID counter produces. Restored movements do not refuse previews made after the restore. This still needs its rehearsal on a restored copy. Require a separately rehearsed, fail-closed plan that makes all imported cohort previews unusable for new effects before serving. Keep existing publication and receipt history; do not rewrite historical proof or carry imported transaction IDs into new fence or cleanup decisions as if they belonged to the restored database.

  For future qualification, use a separate synthetic imported preview for each real admission path: publication and configuration withdrawal. Each must still be unexpired, unspent by either operation, and otherwise eligible with valid OIDC authority and matching inputs. Use a fresh withdrawal idempotency key so replay cannot stand in for admission. An independent positive control for each path must establish that the matching request is admissible without recovery invalidation, without spending either refusal witness. Require each request using an imported preview to be refused because of recovery invalidation, with no new publication, withdrawal receipt, target change, audit entry or queued work.

On either path, before serving, prove that a fresh preview can publish with eligible OIDC authority and that a separate fresh preview is refused without committed effects after a newly recorded live-source movement. Stop if neither path is qualified, or if OIDC sign-in is not proven, the protected export is missing or discrepant, pending local-credential device work is unresolved, or report or machine authority is lost. After a committed retirement, favour forward repair. Never point a pre-cutover image at the upgraded database. An emergency restore requires the matched image, configuration and database together, with traffic stopped and any intervening writes and revocations reconciled before serving again.
