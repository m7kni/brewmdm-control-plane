---
kind: guide
reader: operator
---

# Server operations

This page covers the database authority, migration budgets, release checks and host requirements of
a server you keep.

## Receipt-maintenance database authority

The server requires `BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL`, independently
of `BREWMDM_DATABASE_URL`, even while MDM production is disabled. It authenticates
as `brewmdm_receipt_maintenance`; there is no application-credential fallback,
role membership or `SET ROLE` path. Missing, invalid, unreachable or unsafe job
authority refuses startup with a fixed diagnostic, never a connection URL.
Outside local development, PostgreSQL server identity must be verified.

The dedicated LOGIN must exist **before migration 116**. Its provisioning belongs
to the deployment environment, not the migration: provision LOGIN with NOINHERIT,
NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION and NOBYPASSRLS, with no role
memberships. Schema application grants only schema USAGE and execution of the
bounded receipt-pruning function; it never creates a password or grants receipt
DELETE/UPDATE to the app. Local Compose reads an independent URL-safe
`BREWMDM_RECEIPT_MAINTENANCE_DATABASE_PASSWORD` placeholder. The PostgreSQL init
script runs only on empty PGDATA. Updating a template, recreating a container or
restarting an existing cluster does **not** provision its new login or password.
Do not reset a retained database to satisfy this prerequisite.

The supervised job runs one bounded batch per tick using generated transient
maintenance limits: a 24-hour replay window, five-minute cadence and 1,000-row
batch. PostgreSQL supplies the cutoff clock. Locked expired rows are skipped and
backlogs drain across ticks. Recent receipts replay unchanged; after a receipt
is pruned, the same key resolves again. An unconfirmed cohort COMMIT is a
503 dependency failure, never a claim that nothing was stored: other cohorts
are still attempted and no guessed response is saved. Retry the same key;
a receipt that committed truthfully still replays.

These source contracts are not evidence that an environment's role, secret
reference or autonomous cleanup has been deployed. Existing-environment
provisioning and activation remain separate authorised operations.

## Migration interruption budgets

Server startup and `brewmdmd oidc-config apply` apply the pending immutable migration
chain in one atomic transaction. The exception is a migration carrying a fixed
short transaction budget: it commits on its own, with the pending steps before
and after it each committed as one transaction, so an interrupted chain stops
at a recorded migration and the next start continues from there. Three optional
environment settings control the interruption budgets:

| Key | Default | Bound |
| --- | --- | --- |
| `BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS` | `5` | Each database lock wait, including the schema advisory lock |
| `BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS` | `60` | Each statement, including a wrapped migration batch |
| `BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS` | `120` | The whole apply, including source validation, connection acquisition and commit |

Values must be canonical positive integer seconds (no whitespace, signs,
leading zeroes or fractional values). Empty, malformed, zero, negative or
out-of-range values refuse startup rather than disabling protection. Lock and
statement values have a maximum of `2147483` seconds (PostgreSQL's signed
32-bit millisecond range); the apply maximum is `9223372036` seconds (Go's
positive duration range). An earlier caller deadline always wins.

For a larger batch, explicitly widen the budgets in the server environment,
for example `BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS=10`,
`BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS=180` and
`BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS=600`. Configure the whole-apply budget
to cover the batch, not just one statement. Overrides do not change how the
chain is split into transactions or bypass the advisory lock: a concurrent
second starter still refuses when its wait budget expires. Each transaction
(the whole chain, or one segment before, at or after a budgeted migration)
commits its DDL, digest and ledger rows together, and an interrupted
transaction rolls back only its own segment. A failed upgrade can therefore
stop at an intermediate digest; after that, an older binary whose migration
chain ends before that digest cannot start against the database. Settings are
transaction-local and do not leak onto reused pool connections.

If two servers start the same upgrade, the second can find that the first
has already committed the transaction it was about to run. It checks the
migration history under the lock before continuing. It does not run those
statements again.

If startup stops, [read the committed checkpoint](guide/self-hosting/upgrade-backup-restore.md#read-the-committed-checkpoint).
Check the refusal's `error.type` and `error.action` in the exported server logs.
For `brewmdmd oidc-config apply`, look for `error.cause` and the guidance in
`error.action` or `error.outcome`.

- `schema.lock-unavailable` means PostgreSQL could not grant a lock.
  Check for a long transaction or another upgrade before restarting.
- `schema.query-cancelled` means PostgreSQL cancelled a statement. Check its
  log for the reason and review the statement timeout.
- `schema.deadline` means the apply or calling context reached its deadline.
  Review the whole attempt, including connection and lock waits.
- `schema.apply-unavailable` covers other failures. Check connectivity,
  PostgreSQL logs and the prerequisites for the migrations in this image.
- `schema.advanced` means another server committed migrations while this
  server waited. Restart the same image to plan the remaining steps from
  the verified migration history.
- `schema.incompatible` means the server could not match the database schema
  and migration history to its release. Check which image last upgraded the
  database. Start a compatible image. Keep the database and its migration
  history intact.
- `schema.disk-full` means PostgreSQL reported that it ran out of space.
  Restore free space on the affected volume, then restart the same image.
  The server resumes from the last committed migration.

### Migration 333: command history contracts

Migration 333 replaces nonconforming stored MDM command bodies with empty
placeholders or a sealed marker. It keeps command identities and their queue,
result and history links, but the replaced bodies cannot be recovered from the
upgraded database. This includes lock, erase and clear passcode bodies that lack
an XML declaration, cannot be read or contain delivery-only keys, and bodies
that do not meet the FileVault storage contract. Review pending commands before
upgrading and keep a protected pre-upgrade
[recovery point](guide/self-hosting/upgrade-backup-restore.md#back-up-the-whole-recovery-point).
After upgrading, check pending work and, if necessary, cancel queued commands
and submit them again.

The migration scans and validates command rows. It also alters the audit,
release manifest, rollback directive and API token scope tables, blocking reads
and writes on those tables until the enclosing transaction commits or rolls
back. Rehearse on a separate restore to estimate the time needed and review the
migration interruption budgets above.

### Migration 320: profile movement records

Migration 320 locks the MDM device table and the tables used for commands,
enrolment queues and profile routing while it changes how movement records are
written. Device mutations and writes to those tables can wait until the enclosing
migration transaction commits or rolls back. The locks permit ordinary reads.
When upgrading several nodes, allow for requests to wait or fail during this
period. If the migration cannot acquire a lock within its budget, check for a
long transaction or another upgrade before retrying.

### Before crossing migrations 306 and 307

Back up the database before the first start. Migration 306 retires local
sign-in storage. It stops the upgrade if any of those tables still holds
data. Keep the backup and resolve those records before retrying. The
migration preserves users, sessions and identity provider links.

Download any stored exports you need to keep before crossing migration 307.
It removes existing export jobs and their files when it switches to storing
exports in parts. You can generate new exports after the upgrade, but they
reflect the data at the time you run them.

### Migration 067: audit subject-kind backfill

Immutable migration 067 (`067_mdm_rebind_refused_subject_kind.sql`) drops and
re-adds the channel-rebind CHECK on `audit_events`, backfills `subjectKind` on
existing rebind-refused events, and validates the new constraint. The first
`ALTER TABLE` takes an **ACCESS EXCLUSIVE** lock on `audit_events`; that lock
remains held through the backfill and validation until the enclosing migration
transaction commits or rolls back. It blocks reads as well as writes, so plan
an upgrade window for audit traffic. A large audit table can exceed the default
60-second statement or 120-second whole-apply budget even without contention.

If startup or binding apply times out, let the failed transaction roll back and
inspect the migration failure and database lock contention before retrying.
Previously committed migration segments remain committed; the failed segment's
DDL, backfill, digest and ledger changes roll back together. Do not edit 067,
manually advance its ledger/digest, or reset an evidence-bearing database.
Schedule a quieter window or resolve the blocking transaction, then retry the
same upgrade with explicit finite `BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS`,
`BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS` and
`BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS` overrides in the server or binding-apply
environment. The bounded example above (10/180/600 seconds) is a starting point,
not a promise for every table size: choose a statement budget for the backfill
and validation and an apply budget for the entire pending segment. Preserve
positive bounds and account for any earlier caller deadline. Confirm successful
migration and readiness before resuming operator work; restore the normal
budgets after the upgrade.

Use readiness, rather than process liveness, before operator work:

```sh
curl --fail --silent --show-error http://127.0.0.1:8080/readyz
```

The Compose database is an explicit bind mount at `.data/postgres`. An existing
database advances through the forward migration chain described above, so a
schema change needs no reset. A PostgreSQL data directory does not carry across
major versions: if an older major created `.data/postgres`, the `postgres`
container exits at start and logs that it found old data. To discard the
disposable local database deliberately:

```sh
docker compose down --remove-orphans
rm -rf -- .data/postgres
docker compose up --build
```

That command destroys the local Compose database. It is not a production or
data-preservation procedure. Compose recreates the application roles using
`deploy/postgres/init/`.

There is no checked-in production HA topology. For any non-local deployment,
reproduce the required configuration with server-identity-verified PostgreSQL
and a deliberately configured HTTPS origin; do not copy the Compose-only
private-network PostgreSQL exception.

## Release verification

Compare the running deployment with the release you pinned, without changing it.
Record the running revision and image digest as deployed readback. That does not
prove sign-in, fresh confirmation, alert receipt or that a restored archive can
serve. Use the [cutover witness](runbooks/first-owner-bootstrap.md#cutover-witness)
for those checks on an already bound deployment or an isolated recovery target,
as appropriate. For recovery, follow
[upgrade, back up and restore](guide/self-hosting/upgrade-backup-restore.md),
not release verification.

## Production release and rollback custody

Record the release readback separately from endpoint-update signing custody.
A successful production agent release shows that CI could sign a release manifest.
It does not show that CI cannot reach the separate rollback key.

For rollback custody proof, have an authorised operator confirm the record exists
using secret store metadata only. Check effective permissions for every CI identity,
including any credentials it can obtain. Require a `deny` result on both the
rollback record's data and metadata paths, alongside an allowed result on a path
that identity is meant to use. Do not fetch the rollback key or try to sign a
rollback. Record the scope, date and permission results without credentials or
secret values.

## Server runtime requirements

The control-plane-owned semantic contract is
`internal/config/server_requirements.go`. It states the process-visible,
host-backed surfaces the server needs: a read-only PostgreSQL server-identity
CA file and read-only notification destination files when configured.
Notification files must be owned by UID 65532; the Slack destination file must
have mode `0600` exactly. The server also requires a non-internal egress path
for its external traffic.

This contract intentionally does not prescribe host source paths, Compose
syntax, or a network name. Your deployment translates the requirements into its
own model and has to prove their effect on the host.
