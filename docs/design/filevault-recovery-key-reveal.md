# FileVault personal recovery key reveal

This is the historical passkey design. The serving OIDC route uses in-session
identity-provider confirmation instead of a per-reveal ceremony. For current
production behaviour, see the [operator guide](../operator-guide.md).

Status: built, and changed since. Custody provenance is in `db/migrations/140_mdm_filevault_reveal_provenance.sql`
and `internal/mdm/filevault/ingest.go`; the reveal and its audit event are in `internal/mdm/filevault/reveal.go`.
The per-reveal passkey assertion described below is no longer how a reveal is confirmed. A person needs a
recent confirmation at the identity provider on the signed-in session, and an agent needs a one-use
approval. The rest of this file is the record of the design as it was reviewed: read the code and the
[operator guide](../operator-guide.md) for current behaviour.

## Goal and limits

An operator with the reveal capability can read the **current** personal recovery key of one Mac, and
only after a user-verified passkey assertion made for that one reveal. Each disclosure commits one audit
event and the "revealed since rotation" marker before any key byte leaves the server.

What stays as it is:

- **Production follows escrow.** `cmd/brewmdmd/mdm_filevault_reveal_runtime.go` mounts the reveal exactly
  where escrow is on, in every environment (#340 AC2; an earlier version of this design also refused
  production here). `internal/config/config.go` alone decides escrow, with no environment key, and
  turns it on wherever MDM is configured. The parser accepts only the shape Apple documents.
- **No allowlist growth.** The single FileVault role-name entry in
  `internal/authz/role_name_authority_internal_test.go` (`RevealService.commitReveal`, one check,
  `reasonRevealOwner`) is reused unchanged. The implementation must keep exactly one role-name
  comparison inside a function of that exact name. The two `device-secrets.reveal` route manifest
  entries stay; the capability stays Owner and Admin presets only, never grantable or delegable.
- **One path in every environment.** No stage freshness shortcut. A browser session alone, SSO included,
  never authorises a reveal; an operator with no active passkey cannot reveal.
- **Current key only.** No previous, held, candidate or retired key is ever decrypted or returned.
- **No rotation from the reveal itself**, no change to delivery, retention or shredding. The reveal stamps
  `first_revealed_at` on the status row; an Owner-enabled rotate-after-reveal setting lets the maintenance
  sweep queue a rotation through the existing rotation producer (#340 AC3).

## Threat model

**Asset.** The plaintext personal recovery key of a Mac. Anyone who holds it can unlock that Mac's
FileVault volume. Secondary assets: whether a given Mac has a revealable key (an existence oracle), and
the integrity of the reveal audit trail.

**Actors and what each can do.**

| Actor | Capability assumed | Must not achieve |
| --- | --- | --- |
| Holder of a stolen browser session (cookie pair and CSRF token), no passkey | Any request the session can make | Any key, or learning which Macs have a revealable key |
| Signed-in user without `device-secrets.reveal` | Valid session and own passkey | Any key or eligibility signal |
| Authorised operator, valid session and passkey | One reveal per fresh assertion | A key for another device or reason than the one bound, an old or unattested key, a reveal after the session or challenge expired, a reveal that escapes the audit |
| Attacker replaying captured WebAuthn material | Sign-in, registration, Activation Lock or earlier FileVault assertions | Any reveal |
| Delegated agent or bearer credential | Admitted agent context or `Authorization` header | Any reveal path at all |
| Concurrent writers (sign-in, logout, revocation, role change, Authenticate, CheckOut, ingestion, rotation, retention) | Normal operation | Deadlock with a reveal, a reveal that outlives revocation, or a reveal of a key replaced mid-flight |
| A compromised Mac or a forged check-in | Unsigned or wrongly signed results | A key it supplied being treated as attested custody |

**Out of scope, stated so nobody infers coverage:** an attacker with database write access or the
application's own credentials (provenance columns are trusted-producer records, not tamper evidence);
network timing side channels (no constant-time-over-the-network claim); recall of bytes already sent;
whether the Mac still holds the key at the moment the operator reads it; browser memory erasure.

**Security properties the design must hold, each tied to tests below.**

- P1. No key byte is released unless one transaction has, in order: re-proved the exact admitted session
  and the live capability under lock, verified a fresh UV assertion over a challenge bound to this actor,
  session, device, reason and custody tuple, re-proved the custody tuple under the custody locks, and
  committed the consumption, the audit event and the marker.
- P2. Every wait on a row, advisory or relation lock that can affect authority happens inside the
  earliest remaining deadline. Admission takes no row lock at all.
- P3. Nothing before a valid proof depends on the target: begin responses and pre-proof refusals have the
  same status, body shape and headers for an eligible, ineligible or unknown device.
- P4. Only custody that a verified, signed producer attached to the current authentication generation can
  be revealed.
- P5. Disclosure is exactly once per challenge, and a refusal or unknown outcome never returns a key.

## Facts at base that shape the design

Each of these was a defect in the first version of the reveal (#1254) that this design removes.

1. **Admission locks a session row with no deadline.** `ownerEnrollmentRoutes.authorizeRequest` calls
   `AuthorizeSession`, whose `GetSessionForAuthorization` query in `db/queries/auth/sessions.sql` ends
   `FOR UPDATE OF session`. `WithoutSessionRenewal` in `internal/auth/store.go` skips only the touch
   that follows, not the lock. A session row already locked by another transaction makes admission wait
   for as long as that holder likes.
2. **The shared adapter admits agents.** `authorizeRequest` returns an admitted agent context before it
   looks at cookies.
3. **Begin is an existence oracle.** `BeginReveal` reads custody and returns 409 for an unknown or
   unusable target before any passkey is involved.
4. **The key is opened before the proof.** `Reveal` opens the PRK through the pool-backed
   `OpenMDMFileVaultPRK` (whose `openCurrent` in `internal/crypto/manager.go` can initialise the
   envelope) before `commitReveal` verifies the assertion.
5. **Old custody is revealable.** `readRevealCustody` accepts stale and rotating states and returns the
   previous key when the binding asks; nothing ties an escrow row to the device's authentication
   generation.
6. **The binding has no actor and cascades from the session.** `mdm_filevault_reveal_challenge_bindings`
   (fragment `000000000916`) has no user column, a session foreign key with `ON DELETE CASCADE` and a
   device foreign key, so an unknown channel cannot be bound and collecting a session frees its slot.

## Custody provenance (the producer stamp)

The rule: verify generation at the custody producer, reveal only the current key, and
refuse old or unknown lineage.

**Where the witness comes from.** Only the verified Connect path can stamp. `cmd/brewmdmd/mdm_runtime.go`
composes `issuedMDMVerifier` with `WithRequireIssuedIdentity(true)`; `internal/mdm/command/handler.go`
passes the verified certificate and decoded enrolment to `ReportAndNextWithCertificate`; in
`internal/mdm/command/postgres.go` `reportAndNext` takes `LockTargetMutationScope`, and
`proveConnectSigner` and `commitConnect` (`internal/mdm/command/enrolment_lifecycle.go`) prove the
exact signer before processing and again before commit. After that locked signer and in-flight queue
proof, and before ingestion, freeze an `mdm.AuthenticationWitness` with `ReadAuthenticationGeneration`
for the exact channel, enrolment and live non-zero generation. Freeze it only when all of these hold: a
non-nil signer with issued identity required; a server-side, in-flight, `Acknowledged` `SecurityInfo`
or `RotateFileVaultKey` command; a canonical Mac device enrolment (no user channel, persisted validation
target `macos`, device channel, not User Enrollment). Pass it to ingestion as an internal value; no
field of the device's result contributes to it. A missing or mismatched witness changes nothing about
existing ingestion acceptance; it only means no stamp.

**What ingestion records.** `internal/mdm/filevault/ingest.go` is the only writer that inserts or
promotes escrow.

- On a new accepted INSERT, set the immutable `source_authentication_generation` from the witness, but
  only for a genuinely new value. Under the existing custody lock compare against every retained row on
  the channel (current, previous, candidate, held): CMS digest membership, recorded confirmation digests,
  and a constant-time comparison of the opened canonical PRK bytes. The same bytes re-enveloped, a reused
  digest, unreadable retained evidence or an absent witness all mean NULL. The novelty rule only withholds
  the **insert-route** stamp: a re-inserted copy of a retained key does not become revealable by being
  inserted. It does not stop that key becoming revealable later. If the device then re-reports the same
  key in a signed, in-flight `SecurityInfo` in the current generation, the confirmation route below
  records it as current lineage at that check-in. This is accepted because it gives an attacker nothing
  beyond what a fresh escrow over the same signed device identity already gives. Novelty affects
  provenance only, never acceptance, redaction, capacity or shredding. The comparison uses the same in-transaction opener as the reveal (below).
- A `rotate_result` row starts as a candidate. Only `completeRotation`, when a later in-flight signed
  `SecurityInfo` created after the rotation acknowledgement promotes that exact row, may set
  `rotation_confirmation_authentication_generation`, and only when its witness equals the candidate's
  source generation and enrolment. Historical, unsigned or cross-generation promotion keeps its existing
  operational effect and gains no reveal provenance at promotion: `completeRotation` passes a NULL
  confirmation stamp to `recordConfirmation` (below), so the promoted row is not revealable. After a
  cross-generation promotion it becomes revealable only when a later same-key `SecurityInfo` in the live
  generation confirms it.
- **Same-key confirmation in the current generation.** When a Mac reports the key it already has, ingestion
  inserts nothing: `accept` in `internal/mdm/filevault/ingest.go` takes one of its two same-key
  `SecurityInfo` branches (equal CMS digest, or a different CMS whose opened PRK equals the current
  row's) and, when the command was created after the row was accepted, calls `recordConfirmation`, an
  UPDATE of the existing current row.
- **`recordConfirmation` takes an explicit stamp argument.** Its UPDATE writes
  `confirmed_authentication_generation` to exactly the value it is given, together with
  `last_confirmed_enrolment_id`, so a stamp always describes the enrolment written beside it. It has four
  callers in `internal/mdm/filevault/ingest.go`:
  - the equal-CMS same-key `SecurityInfo` branch and the equal-PRK same-key `SecurityInfo` branch in
    `accept` pass the witness generation when a witness exists (signed, issued identity, in-flight
    `Acknowledged` `SecurityInfo`, canonical Mac device enrolment, and the witness's channel and
    enrolment equal to the report's), otherwise NULL;
  - `completeRotation` (on the promoted candidate) and `failNotApplied` (on the current row) always pass
    NULL. That clears `confirmed_authentication_generation` on the row (the immutable source stamp is untouched, and `completeRotation` may still set the rotation confirmation stamp in the same transaction) and fails closed: neither path makes a key revealable through
    the confirmation route, and the next same-key `SecurityInfo` in the live generation is what
    restores it.

  An unattested confirmation can therefore only remove revealability, never keep a stale stamp. Using the
  stamp at all is safe because, on the two same-key branches, the device itself, over the signed path
  and in the live generation, is reporting that it holds exactly this key now.
- `failRotateSameKey`, terminal settlement, anomaly repair, retention, the scheduler, epoch writers and
  `internal/mdm/filevault/rotation/materialise.go` neither call `recordConfirmation` nor write any stamp.

**What is revealable when.** Authenticate rotates `mdm_devices.authentication_generation`
(`internal/mdm/checkin/postgres.go`) and leaves FileVault rows alone, so after a re-enrolment the old
current row stays current but carries only old-generation stamps.

- **Straight after migration 140:** nothing. Every existing row has all three stamps NULL.
- **After the upgrade, without any key change:** a Mac becomes revealable at its first signed, in-flight
  `SecurityInfo` in the current generation that reports the current key and was created after that row
  was accepted (for example the next one `internal/mdm/filevault/schedule.go` queues). That writes the
  confirmation stamp. A genuinely new key escrowed over the signed path, or a rotation confirmed in the
  same generation, also makes it revealable.
- **After a re-enrolment:** the old stamps no longer match the new generation, so the key is not
  revealable until the same thing happens again in the new generation: one confirming signed
  `SecurityInfo`, a new key, or a confirmed rotation.
- **A locked-out Mac** (stuck at FileVault pre-boot, so it cannot check in) is revealable only if it
  completed one such confirming check-in after the upgrade and after its last re-enrolment. If it did
  not, BrewMDM refuses the reveal and the operator must use another recovery route. This is the cost of
  refusing unattested lineage, and the console's refusal copy does not say which case applies.

## Eligibility predicate

One predicate, used by the begin snapshot and again under the custody locks at finish. A device channel
is eligible when all of these hold:

- exactly one enabled, not checked out, organisation Mac **device** channel enrolment, with no retirement
  tombstone (`RequireActiveDeviceChannel`);
- a live, non-zero `authentication_generation`;
- a status row whose enrolment is E and whose `current_escrow_id` points at the unique `state='current'`
  escrow row;
- the row is attested in the live generation G and live enrolment E by either route:
  - **insert route:** `source_authentication_generation = G`, the row's `enrolment_id = E`, and for
    `rotate_result` also `rotation_confirmation_authentication_generation = G`; or
  - **confirmation route:** `confirmed_authentication_generation = G` and `last_confirmed_enrolment_id = E`
    (any source, since the device itself re-reported this key in G);
- status `stale`, `escrowed_verified` or `rotation_pending` only; no open anomaly, no retention marker, no
  capacity rejection newer than the row's `accepted_at`, no rotation awaiting confirmation or with an
  unknown outcome. A queued or sent but unanswered rotation keeps the current key revealable: until the Mac
  reports a new key, the escrowed key is the one it accepts (#340 AC3);
- sealed format the opener supports (`dek_generation = 1`, `aad_version = 1`).

The **custody tuple** of an eligible channel is `{enrolmentId, authenticationGeneration, escrowId,
prkGeneration}`. Never infer eligibility from serial number, Fleet correlation, the verdict, bootstrap
token presence, highest generation or newest timestamp.

## What is stored: migration 140, fragment 000000001138

This is migration `140` and fragment `000000001138`, straight after #1131 (migration 139, fragment
`000000001137`). A gap is refused, and a fragment sits above the greatest ordinal. One forward step, its gzipped prior snapshot, the fragment, the digest
sidecar, then `just gen-store` before `just gen`. No historical step is edited.

`mdm_filevault_prk_escrow`:

- add `source_authentication_generation uuid`, `rotation_confirmation_authentication_generation uuid` and
  `confirmed_authentication_generation uuid`, all nullable, no default, no backfill. Every existing row
  starts unattested; see "What is revealable when" for exactly how each becomes revealable;
- CHECK each is not the nil UUID when present;
- CHECK a non-NULL `confirmed_authentication_generation` requires non-NULL `last_confirmed_at`,
  `last_confirmed_command_id` and `last_confirmed_enrolment_id`;
- CHECK a non-NULL `rotation_confirmation_authentication_generation` requires `source = 'rotate_result'`, a
  non-NULL equal source stamp, and `state <> 'rotation_candidate'`;
- grant the application role UPDATE on `rotation_confirmation_authentication_generation` and on
  `confirmed_authentication_generation`, each as its own narrow column grant beside the existing
  `last_confirmed_*` grant. Only `completeRotation` writes the first and only `recordConfirmation` writes
  the second. A source test guards both the statements and the call sites. It scans the whole Go tree and `db/queries` (the application role's column grant would let any package write these columns), and it requires exactly four references to `recordConfirmation`, counting method values and every other reference as well as calls: two in `accept` passing the witness and two in `completeRotation` and `failNotApplied` passing a literal NULL.
  it fails if any statement other than those two names either column, and if any call of
  `recordConfirmation` other than the two same-key `SecurityInfo` branches in `accept` passes anything
  but the NULL stamp. The source column gets no UPDATE
  grant, so it is immutable to the application.

`mdm_filevault_reveal_challenge_bindings`:

- delete every existing row first (they are v1 bindings that cannot prove the new contract). Their parent
  `mdm_secret_reveal` challenges are left alone: sibling challenges (Activation Lock) share the purpose,
  and an orphaned FileVault parent cannot be used without a binding and expires normally;
- add `actor_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT` with a UNIQUE constraint: one
  live FileVault ceremony per actor across all sessions, tabs and devices;
- drop the foreign keys on `session_id` and `device_channel_id`. Both become plain values: an unknown
  channel can be bound (needed for begin parity) and physically collecting a session does not free the
  actor's slot. Neither value is ever authority; finish re-proves both;
- CHECK `include_previous = false`;
- keep the challenge primary key, its `ON DELETE CASCADE` from `webauthn_challenges`, the closed reason
  CHECK and the 32-byte digest CHECK. The table keeps its cohort movement and no-truncate triggers from
  fragment `000000001023`; the primary key (the cohort key) is unchanged.

No audit schema change. No change to `webauthn_challenges`, `sessions` or `users`. The existing WebAuthn
DELETE privilege covers slot reclamation.

## Ingress

Only the two existing routes, `POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge`
(begin) and `.../reveal` (finish), mounted only while escrow is on.

Ingress runs before authentication, which runs before proof, exactly as now, and every response is
`no-store`. Ingress refuses with 400: a query string, even a bare `?`; any `Content-Encoding`,
`Idempotency-Key` or `Authorization` header; duplicate or malformed transport headers; a wrong HTTP
`Origin` or Fetch Metadata; a path locator that is empty or over 255 bytes; any body that is not the
closed JSON object. Begin is exactly `{reasonCode, includePrevious}` with `includePrevious` literally
`false` (true is 400, and the service refuses it as well). Finish is exactly `{reasonCode, challengeId,
response}` with a canonical non-nil UUID and the closed assertion object, validated by
`validateAssertionResponse`, so a structurally valid assertion whose embedded `clientDataJSON.origin` is
wrong is a 400 before the service.

## Admission: lock-free paired cookies

A FileVault-only admission adapter replaces `authorizeRequest` on these two routes. It changes no other
route and no shared helper.

1. If the request context carries an admitted agent (`auth.AdmittedAgent`), refuse 401. That and the 400
   on any `Authorization` header at ingress are the agent guards: `Session.AgentGrant` is only ever set
   by the bearer adapter (`internal/httpapi/agent_grant.go`), which these routes never use, so the
   admission SELECT has nothing to check for it. There is no agent branch.
2. Parse the paired credentials with the existing `ownerEnrollmentCredentials`: exactly one
   `__Host-brewmdm-session` and one `__Host-brewmdm-csrf` cookie, canonical lengths, not equal to each
   other, and a single `X-CSRF-Token` header equal to the CSRF cookie. Any failure is 401.
3. Digest both with the existing domains (`brewmdm.session-token/v1`, `brewmdm.session-csrf/v1`).
4. Acquire one pool lease under the request ceiling C (below). Record the monotonic instant `t0`, then
   run **one plain SELECT with no locking clause**, alone in a READ ONLY transaction on that lease:

   ~~~sql
   SELECT session.id, session.user_id, session.idle_expires_at, session.absolute_expires_at,
          challenge.expires_at AS challenge_expires_at,
          clock_timestamp() AS observed_at
   FROM sessions AS session
   JOIN users AS user_record ON user_record.id = session.user_id
   LEFT JOIN webauthn_challenges AS challenge
     ON challenge.id = sqlc.narg(challenge_id)
    AND challenge.user_id = session.user_id
    AND challenge.purpose = 'mdm_secret_reveal'
    AND challenge.consumed_at IS NULL
   WHERE session.token_digest = sqlc.arg(token_digest)
     AND session.csrf_digest = sqlc.arg(csrf_digest)
     AND session.scope = 'general'
     AND session.revoked_at IS NULL
     AND user_record.state = 'active';
   ~~~

   Begin passes a NULL challenge id. The READ ONLY transaction first sets `statement_timeout` locally to
   the remaining ceiling with `set_config(..., true)`, which touches no table, then runs the SELECT and
   commits. The same lease is kept for the authoritative transaction that follows, so there is no second
   pool wait.
5. Refuse 401 if no row, if any timestamp is missing, or if `observed_at` is not strictly before both
   session expiries. A missing or expired challenge at finish is not an authentication failure: it is the
   generic 403, decided before any lock.

Why this closes the finding. PostgreSQL row-level locks do not block plain reads; they block only writers
and lockers of the same row (PostgreSQL manual, "Explicit Locking"). The statement can still wait on a
relation lock that conflicts with ACCESS SHARE, which is only ACCESS EXCLUSIVE (DDL), and on pool
acquisition. Both waits happen before D can exist, so they are bounded by C, not D. Neither can extend
authority, because `observed_at` is evaluated when the row is projected, after every lock the statement
takes, and the deadline is computed from it. Admission does not renew the session: a reveal never slides the idle expiry.

Admission output is a value, never authority: session id, user id, both digests, both session expiries,
the challenge expiry (finish), `observed_at` and `t0`.

## Deadlines

- **C, the request ceiling,** is the earlier of the request context's own deadline and HTTP entry plus
  `mdmSecretRevealAssertionLifetimeSeconds` from `api/admin-api-limits.v1.json` (the only numeric bound
  this design uses; no new number is introduced). C bounds pool acquisition and admission.
- **D, the earliest remaining deadline,** in database time, is `min(session.idle_expires_at,
  session.absolute_expires_at)` at begin and `min(challenge.expires_at, session.idle_expires_at,
  session.absolute_expires_at)` at finish, from the admission row. PostgreSQL infinity counts as no limit.
- **The cutoff** is `t0 + (D - observed_at)` on the monotonic clock, then the earlier of that and C.
  `observed_at` was sampled after `t0`, so the cutoff never lies later than D. Every later sample under a
  lock can only move D earlier; nothing ever extends it, including a concurrent touch that slides the
  session's idle expiry while the reveal waits.
- **Recomputation at every locked sample.** Each clock sample under a lock is taken with its own
  monotonic instant `t_before` recorded just before the sampling statement is sent. With the locked
  expiries giving `D' = min(D, locked values)`, the transaction sets `D := D'` and
  `cutoff := min(cutoff, t_before + (D' - sample))`, and refreshes the context deadline to the new
  cutoff. So a shortened D tightens the monotonic cutoff that the post-COMMIT publication check uses.
- **Enforcement.** The authoritative transaction runs on a context that expires at the cutoff. Before each
  statement that can wait, the transaction sets `statement_timeout` and `lock_timeout` locally to the
  then-remaining milliseconds (rounded down, refused at zero) with one `set_config(..., true)` call, the
  pattern `internal/schema/apply.go` and `internal/mdm/cohort/service.go` already use. After each lock wait
  the transaction samples `clock_timestamp()` and requires it to be strictly before D.
- **On expiry** anywhere before COMMIT: roll back and answer the generic 403 if the client is still
  connected. A connection whose statement was cancelled or whose state is unknown is closed, not returned
  to the pool.

## Begin sequence

| Step | Locks taken | Wait bound | Refusal |
| --- | --- | --- | --- |
| B1 Ingress | none | HTTP read deadlines | 400 |
| B2 Admission (lock-free SELECT) | none (ACCESS SHARE only) | C | 401 |
| B3 BEGIN READ COMMITTED; lock user `FOR UPDATE`, then session `FOR UPDATE OF session, user_record` through `RequireSessionCapability`; then a plain read of the now locked session row checks it is the admitted id and user with both admitted digests; D shortened by the locked expiries | user row, session row | cutoff | generic 403 |
| B4 Actor slot: read the actor's binding and its parent challenge (plain reads; reveal writers for the same actor are serialised by the user lock, but retention's `DeleteExpiredWebAuthnChallenges` is not). Live parent: refuse. Expired parent: delete exactly that parent by id, user, purpose and `expires_at <= now`; the cascade removes the binding. Zero affected rows means retention already removed it, and is success, not a mismatch | the expired parent challenge row, which can wait on a concurrent retention delete | cutoff | generic 403 (busy) |
| B5 Target snapshot: one indexed, metadata-only plain SELECT applying the eligibility predicate. No ciphertext, no envelope, no row or advisory lock on any device or custody row | none | cutoff | none: an ineligible or unknown target continues identically |
| B6 `BeginSecretRevealTx` with UV required and the actor's own active credentials; digest v2 (below); insert the binding with actor, session value, channel value, reason, `false` and digest | new challenge and binding rows. Another reveal of the same actor cannot conflict while the user lock is held, but a concurrent retention cascade can leave the old binding tuple uncommitted, so the unique-index check can wait on it | cutoff (`lock_timeout`, `statement_timeout` and the context) | 503 on dependency failure; deadline expiry 403 |
| B7 Clock strictly before D; COMMIT; return `200 {challengeId, publicKey}` only on known commit before the cutoff | | cutoff | 403 late, 503 failed or unknown |

**Binding digest v2.** SHA-256 over a canonical, typed, ordered encoding with domain
`brewmdm.mdm-filevault-reveal-binding/v2`: challenge id, actor id, session id, the exact path channel, the
closed reason, the purpose `filevault.prk.current`, and the custody tuple, or an explicit null when the
target is not eligible. Canonical UUID strings and decimal integers; no concatenation that two inputs
could share. Only the common fields and the digest are stored, never an eligibility flag. The options,
credential set, timeout and response for an ineligible target are identical to an eligible one. A
binding with a null tuple can never become a reveal, because finish recomputes the digest from the locked
tuple.

## Finish sequence

One READ COMMITTED transaction on one leased connection, every step under the cutoff.

| Step | Locks taken, in this order | Wait bound | Refusal and effects |
| --- | --- | --- | --- |
| F1 Ingress, then admission (lock-free) | none | HTTP deadlines, then C | 400, then 401; missing or expired challenge 403 with no lock |
| F2 BEGIN; user `FOR UPDATE`, then session `FOR UPDATE OF session, user_record` (`RequireSessionCapability`, capability `device-secrets.reveal`); exact id, user and digest check on the locked row; D shortened | user, session | cutoff | 403, rollback |
| F3 Parent challenge `FOR UPDATE` by id, actor, purpose `mdm_secret_reveal`, unconsumed; clock after the lock; D shortened by its `expires_at`; then a plain read of the binding (its only deleter, the parent cascade, is now excluded) and match actor, session, channel, reason and `false` | challenge row | cutoff | 403, rollback |
| F4 Credential: `FOR UPDATE NOWAIT` on the exact `(actor, raw credential id, passkey, active)` row, before reading its state or writing anything | credential row, no wait | none: SQLSTATE `55P03` or no row ends the attempt | 403, rollback, no retry |
| F5 Verify through a FileVault-only entry to the shared verifier: challenge digest, RP id, origin, allow list, UV, signature, counter. Clone warning: write only the clone flag on the held row, check the clock, COMMIT, answer 403 with the existing flagged code. Otherwise update the counter and consume the challenge on the rows already held | rows already held | cutoff | 403 rollback, or clone-only commit |
| F6 Role check in `RevealService.commitReveal`: an Owner must have used a native Owner credential (the verified credential, never the session's sign-in credential) | none | | 403, rollback |
| F7 Target, in the same plan shape as operator rotation: a plain read of the channel's device enrolment, then `LockTargetMutationScope` with that enrolment (or with the path channel alone when there is none), which takes the channel advisory, lineage advisories, device row and enrolment rows; `LockDeviceChannel`; `RequireActiveDeviceChannel`; advisory `filevault-prk:<channel>`; then the status row and the current escrow row `FOR UPDATE`; clock after the waits | as listed, the canonical target order | cutoff | 403, rollback |
| F8 Re-apply the eligibility predicate on the locked rows; recompute digest v2 from the locked tuple; constant-time compare with the stored digest | none | | 403, rollback |
| F9 Clock strictly before D; open the exact row with the in-transaction opener (below) | none | cutoff | 403 for missing, wrong or corrupt custody; 503 only for a proven dependency fault |
| F10 Delete the consumed parent challenge (cascade removes exactly one binding; check affected rows); set `revealed_since_rotation = true` on exactly the locked status row; insert one audit event; take advisory `sensitive.reveal.burst:<actor>` and run the existing burst notice | burst advisory | cutoff | rollback on any count mismatch |
| F11 Final clock strictly before D; set `statement_timeout` to what remains; COMMIT | | cutoff | see outcomes |
| F12 Release the pool lease (after a known commit, or after closing a connection in an unknown state), then publish | none | cutoff | see outcomes |

Every refusal before COMMIT is a rollback, except the clone-only commit in F5. A deadlock abort (SQLSTATE
`40P01`) at any step is mapped to the generic 403 after rollback, never to 503 and never retried. A rolled-back attempt
leaves its challenge and slot exactly as they were, with the original expiry.

**Lock order and deadlock analysis.** The reveal takes: user, session, challenge, credential (NOWAIT),
then the target prefix used by every MDM target mutator, then `filevault-prk`, status and escrow, then
the burst advisory.

- Touch, logout and revocation lock the session row alone or after the user row, so they wait behind the
  reveal for at most its cutoff, and the reveal waits for them inside its deadline.
- Four existing callers lock session and user together in one statement, `FOR UPDATE OF session,
  user_record` with no user-first lock, so PostgreSQL may lock the session first (the comment on
  `lockPrincipalUser` in `internal/auth/principal.go` says so): `LockPolicyOwnerAuthority`
  (`db/queries/policy/policy.sql`, called from `internal/policy/activation.go`), `RequireFreshGeneralSession`
  (`internal/auth/store.go`), `LockGeneralSessionForDeviceApproval` (`internal/device/revocation.go`) and
  `RegisterRecoveryAddressForFreshNativeOwner` (`internal/recovery/postgres_store.go`). If one of them
  takes the operator's session row while the reveal holds the user row, PostgreSQL's deadlock detector
  aborts one side after `deadlock_timeout`. The landed reveal already has this shape. It is bounded and
  fails closed: when the reveal is the victim it rolls back and answers the generic 403. The design does
  not change those callers.
- Sign-in's `GetDiscoverableActiveUser` (`db/queries/auth/webauthn.sql`) locks credential and user in
  one statement with no guaranteed order. The reveal holds the user and wants the credential; NOWAIT turns
  the possible reverse edge into an immediate 403 instead of a deadlock or a wait.
- Operator rotation (`internal/mdm/filevault/rotation/rotation.go`) authorises the actor first, then the
  target prefix, then `filevault-prk`: the same order. Authenticate, CheckOut and ingestion take the target
  prefix and then `filevault-prk`, holding no actor rows.
- Retention deletes challenges parent first; the reveal locks the parent before reading the binding.

**In-transaction opener.** A FileVault-specific opener on the caller's `pgx.Tx`: a plain
`GetInstanceDEKEnvelope` SELECT through that transaction, the already composed static wrapping key for
the exact version, and the FileVault AAD and payload checks in `internal/crypto/mdm_filevault.go`
(instance, record, purpose, channel and PRK generation). No second connection, no initialisation, no
rewrap or share lock, no remote resolver, no exported DEK. Missing, mismatched, non-static or corrupt
envelopes refuse. Temporary DEK, PRK and encoded buffers are cleared on every exit; Go and JavaScript
strings are not promised erased.

## Commit and publication outcomes

| Outcome | HTTP | Durable effects |
| --- | --- | --- |
| COMMIT acknowledged, monotonic clock still before the cutoff (as recomputed), client connected | 200 with the key, `no-store` | consumption, binding deleted, one audit event, marker set |
| COMMIT acknowledged after the cutoff, or the request was cancelled | generic 403, no key | the same effects; nobody saw the key |
| COMMIT definitely failed | 503, `retryable: false`, no `Retry-After` | none |
| COMMIT sent, acknowledgement lost or unknown | 503, `retryable: false` | unknown; never resolved by querying the audit, never retried or compensated |

The pool lease is released before anything is written to the client, so a slow reader never holds a
database connection; only the key buffer outlives the transaction. The cutoff is then checked again
immediately before the first header or body byte, with nothing asynchronous in between. The success body keeps the existing fields: channel, key, positive generation, escrowed time,
state (`stale` or `escrowed_verified`, with the console warning that a stale key may differ from the
Mac's), and `previousRecoveryKey` and `previousGeneration` always null. COMMIT is the linearisation point
of disclosure, not a guarantee of delivery.

## Audit record

Exactly one `mdm.filevault.prk-revealed` event per committed reveal, inside the reveal transaction, in
the existing closed v1 shape the database CHECK enforces: `actor_user_id` the actor, `subject_id` the
existing hashed device subject (`fileVaultDeviceSubject`), `occurred_at` database time after the burst
lock, and data `{schemaVersion: 1, prkGeneration, fallbackGeneration: null, reasonCode}`. Never the key,
CMS, assertion, challenge, binding digest, request or response body.

A refusal writes no audit event. Refusals still go through the existing authorisation decision telemetry
(`obs.RecordAuthorizationDecision`), which carries no target detail. The clone-only commit writes only the
credential flag, as today.

## Rate limits and abuse bounds

No new numeric limit is introduced; numeric bounds come only from the limits files.

- **One live ceremony per actor** (the unique actor binding), across all sessions and tabs. A begin while
  one is live is the generic 403. So an actor holds at most one outstanding FileVault challenge, for at
  most the assertion lifetime; an abandoned or failed attempt holds the slot until it expires; a
  successful reveal frees it in the same commit. There is no cancel endpoint and no eviction.
- **One reveal per fresh user-verified assertion**, so every disclosure needs a human gesture on the
  operator's own authenticator.
- **Burst notice.** The existing `mdm.filevault.reveal-burst` notice fires at the protocol threshold
  (`AccessControlV1SensitiveRevealBurstThreshold` within its window). It alarms and never refuses:
  blocking a locked-out user's recovery is the worse failure, which matches how established MDM products
  treat recovery-key retrieval (permission plus audit, no hard cap).
- **Bounded waits.** Each request can hold rows for at most its cutoff, itself at most the assertion
  lifetime.

## Public responses

- **400** ingress failures, listed above.
- **401** missing, malformed, duplicate or mismatched paired credentials; no, revoked, expired or
  wrong-scope session at admission; an admitted agent. The existing opaque authentication body.
- **403** one generic `no-store` refusal for everything after admission: lost capability or session
  during the wait, busy slot, missing or expired challenge, binding mismatch, wrong RP, signature, UV or
  credential, NOWAIT contention, Owner without a native credential, target or custody refusal, deadline
  expiry, and a known commit observed too late. The one exception is the existing clone-flagged code,
  which depends only on the operator's own credential and is decided before any target work.
- **503** a proven dependency fault or a failed or unknown COMMIT; `retryable: false`; never for missing
  or unopenable custody, and never for a deadlock abort (`40P01`), lock or statement timeout, which are
  the generic 403.
- Begin never answers differently for eligible, ineligible and unknown targets.
- `internal/httpapi/mdm_filevault_reveal_openapi.go` is updated to match: no custody 409, `includePrevious`
  false only, null-only fallback fields.

## Console

The control lives on the MDM-only Mac enrolment record, Configuration tab, reached through real
navigation from Devices (`web/src/app/router.tsx`, `enrolment-record-model.ts`,
`MDMEnrolmentDetailPage.tsx` and `MDMFleetSection.tsx` under `web/src/features/mdm-enrolments/`).
`GET /api/v1/mdm/enrolments/{enrolmentId}` gains an optional closed `fileVaultReveal: {deviceChannelId}`
locator, derived from the mounted runtime, the browser's capability and the exact enrolment-to-channel
relation, never from escrow state, so it is the same for eligible and ineligible custody. It is omitted
for bearer and agent callers, when escrow is off, without the capability and for the wrong enrolment.

The dialog runs choose reason, starting, awaiting passkey, submitting, then shown or refused. Each
attempt owns a fresh token, an AbortController and the captured session epoch, route visit, tab, target
and reason. Every invalidating event detaches the token and clears any key synchronously first: close,
Escape, reopen, changed reason or target, navigation away, unmount, page hide, document hidden, any
authentication publication, a 401 recheck, session expiry and sign-out. `logout()` in
`web/src/primary-auth-flows.tsx` notifies the reveal gate synchronously before it calls
`client.logout()`. The token is checked after begin returns and before prompting, and after the assertion
resolves and before the finish request is dispatched, in the same turn. An invalidation before dispatch
means **zero finish requests**, even when the passkey prompt ignores abort. The key is shown only for a
validated, matching, current-only success in the same open dialog; no cache, storage, URL, retry,
telemetry or analytics. After dispatch the console can drop the response but cannot undo the server's
commit, and says so.

## Failure cases and the tests that prove them

All database tests use real PostgreSQL, the application role and separate connections with explicit
barriers and `pg_blocking_pids()` or `pg_stat_activity` probes, never sleeps. Where a test needs a short
deadline it shortens the challenge's `expires_at` or the session's `idle_expires_at` through the owner
connection; it never edits the limits file or a test budget. Each red is the failure expected on the
unchanged base. Read the "Go test watchdog" section of `AGENT-NOTES.md` before adding tests to
`internal/httpapi`.

### The session lock race

**`TestFileVaultRevealAdmissionDoesNotWaitOnALockedSession`** (finish) and its begin twin. Begin a real
ceremony and produce a valid assertion with a software authenticator. On a second connection,
`SELECT ... FROM sessions WHERE id = $1 FOR UPDATE` and hold it. Shorten the challenge's `expires_at` to
a few seconds ahead. Send the finish request. Assert, in order:

1. a test-only hook at the end of admission fires while the holder still holds the row, and
   `pg_blocking_pids()` never shows the reveal backend blocked during admission;
2. the reveal's transaction backend then appears blocked by the holder (the wait inside the deadline);
3. the response arrives before the holder releases (the holder releases well after the shortened expiry),
   and is the generic 403 with zero key bytes;
4. afterwards the challenge is unconsumed, the credential counter is unchanged, no binding was deleted,
   and there is no audit event and no marker.

Red on base: `AuthorizeSession` waits in `GetSessionForAuthorization ... FOR UPDATE OF session`, so the
hook never fires while the row is held and the response comes only after release; steps 1 and 3 fail.
Variants with real writers: a logout paused before commit (commit after the reveal admitted: 403 after the
wait); a session touch paused before commit that extends `idle_expires_at` (the reveal still refuses at
the original D, proving the deadline never extends).

### Admission and deadline

| Case | Expected | Test and red on base |
| --- | --- | --- |
| Session idle or absolute expiry earlier than the challenge's; holder on the user row | 403 at the session expiry, not the challenge's | `TestFileVaultRevealDeadlineIsTheEarliestExpiry`; base has no deadline and refuses only after release |
| The owner connection shortens the session's `idle_expires_at` after admission; the reveal then waits on a gated COMMIT past the new expiry | no key: the recomputed cutoff, not the admission cutoff, governs publication | `TestFileVaultRevealCutoffFollowsShortenedDeadline` |
| A real `LockPolicyOwnerAuthority` (or `RequireFreshGeneralSession`) transaction on the same session takes the session row while the reveal holds the user row, so PostgreSQL aborts one side with `40P01` | if the reveal is the victim: generic 403, rollback, no effects, no retry; the other side is unaffected when it survives | `TestFileVaultRevealDeadlockIsGenericRefusal`; red on base: the base maps every non-sentinel error to 503 |
| ACCESS EXCLUSIVE held on `sessions` across the expiry, then released | 401: `observed_at` is after the release | `TestFileVaultRevealAdmissionClockFollowsRelationWaits`; base samples time before its locked read |
| Admitted agent context; `Authorization` header | 401; 400 | `TestFileVaultRevealRefusesAgentsAndBearers`; base admits the agent |
| Reveal requests never renew the session | idle expiry unchanged after begin and finish | `TestFileVaultRevealDoesNotRenewSession`; base touches the session |
| Cookie pair or CSRF header mismatch, duplicate cookie | 401 | existing `TestFileVaultRevealRouteRefusesStaleOrRevokedSession` extended |

### Begin

| Case | Expected | Test and red on base |
| --- | --- | --- |
| Eligible, ineligible (each predicate clause), unknown channel | identical status, headers and body shape; options differ only in random fields | `TestFileVaultRevealBeginDoesNotRevealEligibility`; base answers 409 for unavailable |
| Status or escrow row locked by another transaction during begin | begin completes without waiting | `TestFileVaultRevealBeginTakesNoTargetLocks`; a regression guard that is green on base (base reads custody without locks); the parity test above is the red one |
| Second begin while a ceremony is live, any session of the same actor | 403; one binding | `TestFileVaultRevealOneCeremonyPerActor`; base allows many |
| Two sessions of one actor begin concurrently | exactly one binding, no unique-violation error surfaced | same test |
| Expired slot | reclaimed by the next begin; sibling challenges untouched | `TestFileVaultRevealReclaimsOnlyTheExpiredSlot` |
| Retention deletes the expired parent between B4's read and its delete | zero affected rows is success; begin issues a new ceremony | same test, with retention gated on a second connection |
| Session physically deleted while the ceremony is live | slot still held until expiry | `TestFileVaultRevealSlotOutlivesSessionCollection`; base cascades |
| `includePrevious: true` | 400 | route test; base accepts it |

### Proof (AC1, AC2)

| Case | Expected | Test and red on base |
| --- | --- | --- |
| Valid UV assertion over the bound challenge, eligible current key | the bound key, once | `TestFileVaultRevealRouteRequiresPurposeBoundPasskey` extended; red: custody spy sees the open before verification |
| Sign-in, registration, Activation Lock challenge ids; another device, reason or session of the same actor; consumed replay; expired | 403, no effects | `TestFileVaultRevealRefusesForeignAndReplayedChallenges` using real ceremonies, not a relabelled purpose |
| Two concurrent finishes of one challenge | one 200, one 403; one audit event | `TestFileVaultRevealDiscloseExactlyOnce` |
| Wrong UV, RP or origin inside the assertion; another user's passkey | 403 (embedded origin 400 at ingress); zero opens | same suite, custody spy |
| Credential row held by a sign-in paused inside `CompleteDiscoverableLogin` | immediate 403 through NOWAIT, not a deadlock or timeout; sign-in completes; no effects | `TestFileVaultRevealCredentialContentionRefusesWithoutWaiting`; base waits |
| Clone warning | only the flag committed; flagged 403; no consumption, audit or marker | `TestFileVaultRevealCloneOnlyCommit` |
| Owner or Admin session no identity provider proved (#1668) | 403 | `TestFileVaultRevealRouteRequiresAProvedSession` |
| Role without the capability; demotion or revocation while the reveal waits on the user row | 403 | existing role test plus a mid-wait demotion case |

### Custody and lineage (AC4, the generation rule)

| Case | Expected | Test and red on base |
| --- | --- | --- |
| New Authenticate (same enrolment UUID) between begin and finish | 403 | `TestFileVaultRevealRefusesChangedGeneration`; base reveals |
| Replacement PRK between begin and finish | 403 | existing `TestFileVaultRevealRefusesCustodyReplacedAfterOpen` reworked |
| Ineligible at begin, eligible at finish | 403 (null tuple digest) | `TestFileVaultRevealDecoyNeverBecomesReal` |
| Authenticate, CheckOut or ingestion holding the target prefix while the reveal reaches F7; and the reverse, the reveal holding it first | the reveal waits inside its deadline and then refuses on the changed tuple; the writer waits for the reveal's commit and its post-image is never revealed by that attempt | `TestFileVaultRevealSerialisesWithTargetWriters` |
| NULL source stamp, old-generation stamp, rotated key without the confirmation stamp, stale or rotating status, open anomaly, retention marker, held or previous only | 403 at finish, parity at begin | `TestFileVaultRevealRefusesUnattestedCustody`; base reveals stale and rotating |
| Previous key | never decrypted or returned | `TestFileVaultRevealIncludesPreviousOnlyWhenBound` replaced by a never-previous test |
| Missing, wrong-version or corrupt envelope | 403; no envelope initialised; one lease | `TestFileVaultRevealOpensInsideTheTransaction`; base initialises through the pool |

### Producer provenance (AC2 of #340, P4)

`internal/mdm/command` and `internal/mdm/filevault` integration tests with real signed Connect: first
current escrow is stamped; an obsolete command, wrong or revoked signer, unsigned `ReportAndNext` and test
storage paths are not; same-key confirmation, a re-enveloped held or previous value and unreadable
retained evidence get NULL; a distinct new value is stamped; rotation promotion in the same generation
sets the rotation confirmation stamp and a cross-generation or unsigned promotion does not. Each of these
cases also runs a real reveal and asserts its outcome (200 or the generic 403), not only the column. No
test seeds positive provenance by SQL. Red on base: the columns do not exist.

Same-key confirmation, each through real signed Connect and then a real reveal:

| Case | Expected | Test and red on base |
| --- | --- | --- |
| Row escrowed before the upgrade (all stamps NULL); signed in-flight `SecurityInfo` in the current generation reports the same key (both branches: equal CMS digest, and a different CMS with an equal PRK) | `confirmed_authentication_generation` = live generation; the key becomes revealable | `TestFileVaultConfirmationInCurrentGenerationMakesKeyRevealable`; red: the column does not exist and the reveal refuses |
| Same-key report in an old generation: (1) a row confirmed in generation G1, then Authenticate moves the device to G2; (2) the result of a `SecurityInfo` queued in G1 arrives after that Authenticate | (1) the G1 stamp does not match G2, so the reveal refuses; (2) Authenticate deleted the G1 queue, so `LockMDMCommandResultForEnrolment` finds no row and `reportAndNext` returns `ErrUnknownCommand` (`internal/mdm/command/postgres.go`) before ingestion runs; no stamp is written. The witness is frozen under the same target lock Authenticate takes, so a witness can never be older than the live anchor | `TestFileVaultConfirmationInOldGenerationDoesNotAttest` |
| Same-key report over an unsigned `ReportAndNext`, a non-issued signer, or a command that is not in flight (obsolete command UUID, created before the row was accepted) | no stamp; an earlier stamp is cleared, not kept; not revealable | `TestFileVaultConfirmationNeedsSignedInFlightReport` |
| Re-enrolment with an unchanged key: stamped row, then Authenticate | refused until one confirming signed `SecurityInfo` in the new generation, then revealable | `TestFileVaultRevealAfterReEnrolmentNeedsOneConfirmation` |
| Locked-out Mac: stamped in the current generation, then no further check-in | revealable; and a Mac that never confirmed after the upgrade is refused | `TestFileVaultRevealLockedOutMacNeedsPriorConfirmation`, which documents the operational limit |
| Old key re-reported: a retained key arrives again and is inserted with a NULL source stamp; then the next signed, in-flight `SecurityInfo` in the current generation reports the same key | not revealable after the insert (generic 403); revealable after that confirmation | `TestFileVaultReReportedOldKeyRevealableOnlyAfterConfirmation` |
| Rotation acknowledged in G1 (`awaiting_confirmation`), Mac re-enrols to G2 (the rotation survives settlement), then a signed G2 `SecurityInfo` matches the candidate and `completeRotation` promotes it | promotion happens; no rotation confirmation stamp (G1 source, G2 witness); confirmation stamp NULL; the reveal is refused (generic 403) until a later same-key G2 `SecurityInfo` confirms it, then 200 | `TestFileVaultCrossGenerationPromotionDoesNotAdmitReveal`; it fails if `completeRotation` can write the G2 stamp |
| A rotation fails as not applied: a signed `SecurityInfo` created after the acknowledgement reports the old key, so `failNotApplied` deletes the candidate and confirms the current row | confirmation stamp cleared to NULL; the reveal is refused unless the insert route still attests the row, and becomes revealable again at the next same-key `SecurityInfo` | `TestFileVaultFailNotAppliedDoesNotAdmitReveal` |
| Any statement other than `recordConfirmation` and `completeRotation` names a confirmation column, or any `recordConfirmation` call outside the two same-key `SecurityInfo` branches passes a non-NULL stamp | guard fails | `TestFileVaultConfirmationStampWritersAndCallSites` (a source guard over statements and call sites) |

### Commit and atomicity (AC3)

| Case | Expected | Test |
| --- | --- | --- |
| COMMIT rejected by a test-only deferred constraint trigger | 503, no key, no partial effect | `TestFileVaultRevealReturnsNothingWhenCommitFails` kept |
| COMMIT gated by a deferred action; the cutoff passes while the backend waits | no key; the database outcome checked independently | `TestFileVaultRevealLateCommitReturnsNoKey` |
| COMMIT succeeds, acknowledgement delivered after the cutoff (test-only seam) | 403, effects exactly once | same test |
| Acknowledgement lost at a test-only connection seam | 503, zero key bytes, no retry | `TestFileVaultRevealUnknownCommitReturnsNoKey` |
| Success | one v1 audit event, marker set, binding and parent gone, read from another connection after the response | `TestFileVaultRevealCommitsAuditAndMarker` |
| Burst threshold | one notice | existing `TestFileVaultRevealBurstRaisesOneNoticeAtThreshold` |

### Exposure (AC5) and migration

- Migration: fresh install equals upgrade from the predecessor; existing bindings removed and sibling
  challenges kept; every CHECK refuses its bad row; the application role cannot UPDATE the source stamp;
  generated schema and custody guards pass with the four inputs staged as real index blobs.

### Console (AC6)

A Playwright spec beside `web/e2e/activation-lock.spec.ts`: navigate Devices to the MDM-only Mac record,
Configuration tab; choose a reason; a virtual UV authenticator; exactly two matching POSTs; the key only
after a committed success and gone on close. Negatives with a deferred passkey that ignores abort and a
counted finish route: sign-out with logout still pending, close, reopen, navigation, tab change, unmount,
page hide and expiry each give zero finish requests and no stale UI; a dispatched-then-closed attempt
gives exactly one request and no late display; wrong channel, malformed or non-null fallback responses
never render. Locator parity across custody states and omission for bearer, disabled, wrong platform and
role are server tests.

## Decisions made in this design

| Decision | Reason |
| --- | --- |
| Admission is one plain SELECT with no lock and no renewal; the locked re-proof happens inside the transaction | Row locks never block plain reads, so no session-row wait can precede the deadline; the only pre-deadline waits are bounded by C and sampled before D is computed |
| Re-proof checks the exact admitted session id, user and both digests under the lock, and lets locked values only shorten D | A session revoked, demoted or rotated during admission cannot carry over; a concurrent touch cannot buy time |
| Per-statement `statement_timeout` and `lock_timeout` refreshed to the remaining budget, plus the context deadline | Server-side bound even if client cancellation is lost; the pattern already exists in the repository |
| Post-commit check uses the monotonic cutoff only, with no second database clock read | The cutoff is already conservative; a second read only adds a 503 class |
| Keep the existing clone-flagged 403 code | It depends only on the operator's own credential and is decided before target work, so it is no target oracle, and it tells the operator to use another passkey |
| Audit stays v1 with `fallbackGeneration` null; no session or credential fields | The closed CHECK shape answers who revealed which device's key, when and why; extending it would migrate the audit CHECK and every reader for little gain |
| No hard reveal cap; one ceremony per actor plus the alarm-only burst notice | Established MDM practice is permission plus audit; a cap would block recovery of a locked-out user |
| Existing escrow starts unattested after the migration; a signed same-key `SecurityInfo` in the current generation writes a confirmation stamp that makes it revealable | No backfill can prove provenance, and a Mac that keeps its key never inserts a new row, so without the confirmation route no pre-upgrade or re-enrolled Mac could be revealed short of a rotation. The device's own signed re-report in the live generation proves current lineage. The insert-route novelty rule only withholds the insert stamp; a re-reported old key becomes revealable at the next same-key confirmation, which is accepted |
| `recordConfirmation` takes an explicit stamp; only the two same-key `SecurityInfo` branches pass the witness, `completeRotation` and `failNotApplied` pass NULL | Rotation promotion and failure must not admit a reveal through the confirmation route; NULL clears and fails closed, and the next same-key check-in restores it |
| A deadlock abort is the generic 403 | It is a bounded, fail-closed outcome of existing callers' lock order, not a dependency fault |
| The pool lease is released before the response is written | A slow client must not hold a database connection |
| Bindings use value columns for session and channel | Begin parity needs an unknown channel to bind, and the slot must survive session collection |
| A busy slot is the generic 403, and the console says no key was shown and that a reveal started in the last minute must expire first | One public refusal after admission keeps the contract small; the slot depends only on the actor, so a distinct code would be safe but is not needed |
| F7 copies operator rotation's lock plan (enrolment-scoped `LockTargetMutationScope`, then the channel advisory and `filevault-prk`) | It is an existing actor-first writer with the same lock set, so the reveal adds no new lock order; a test shows Authenticate, CheckOut and ingestion serialise with it |
| One pool lease per request, admission in its own READ ONLY transaction | No second pool wait after the deadline is known, and `statement_timeout` bounds the admission read server-side |

## Not claimed

Timing
indistinguishability over the network, erasure of strings, and the Mac's state at the moment of reading
are not claimed.
