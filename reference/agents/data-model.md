# Data model and migrations

Use this guide when changing what BrewMDM stores or how it reads existing data.
Start with the fact you need to preserve, not with the shape of a console view.
Two rows that describe the same device may answer different questions and must
not be used in place of each other.

## Find the owner of a fact

- **Identity and authority.** Agent endpoints, keys and sessions live in the
  endpoint schema. Apple MDM devices and enrolments have their own channel
  identities. An explicit MDM correlation may refer to an agent endpoint, but
  it does not change endpoint ownership or grant agent authority. Follow the
  keys in `db/schema/` and the owning queries in `db/queries/endpoint/` and
  `db/queries/mdm/`. Do not join authorities by display name or serial number.
- **Observation and current state.** The Homebrew inventory schema separates
  accepted observations from the current head and package projection. An
  out-of-order observation can be retained without becoming current. Read the
  projection to find the current state, or the observation history to find what
  was reported. Neither is evidence of authorisation.
  See `db/queries/inventory/` and the [enforcement contract](../../docs/homebrew-policy-enforcement.md).
- **Intent, delivery and outcome.** A recorded policy delivery is not evidence
  that the endpoint applied it. The policy application projection joins delivery
  to acknowledgement by endpoint and effective revision. Delivery with no
  acknowledgement gives an unknown outcome. Follow `db/queries/policy/` and the
  policy fragments rather than guessing from the most recent revision.

For a new read, trace the named SQL back to the keys, constraints and grants in
`db/schema/`. Each block in `sqlc.yaml` sees the whole schema but generates Go
code for its own query domain. Change the query source under `db/queries/`, not
its generated store under `internal/store/`. For a write that changes several
facts together, trace the service's transaction boundary as well as the SQL.
Separate generated packages do not imply separate transactions.

## Keep fresh and upgraded databases equivalent

[How a database is upgraded](../../docs/guide/data-model/index.md) describes the runner.

Both paths must reach the same catalogue, including constraints, indexes and
grants. A fresh install cannot prove that a backfill preserves existing rows.
A passing upgrade cannot prove that the fresh schema is complete.

## Prepare one forward step

1. **Start from the exact predecessor.** Keep the gzip of the previous
   `internal/schema.Build` SQL at `db/migrations/snapshots/<from-digest>.sql.gz`.
   This is schema source, not a database dump. `Build` includes the fragment
   names in SQL headers and supplies missing final newlines. Hashing a plain
   concatenation or using `pg_dump` will not produce those bytes.
2. **Describe the target in the schema, and the transition in the migration.**
   Use the maintainer-assigned schema ordinal and migration id. New fragments
   use a 12-digit zero-padded ordinal above existing ordinals and after their
   dependencies. Keep DDL visible to sqlc rather than hiding it in a `DO` block.
   Backfill existing rows in the forward step before enforcing constraints that
   depend on those rows. Preserve existing identifiers and relationships unless
   the change explicitly requires otherwise.
3. **Bind the step to both digests.** The three-digit `NNN_<name>.sql` step
   begins with the `brewmdm-migration`, `from-digest` and `to-digest` SQL comment
   headers in that order. The id matches the filename, the from digest is the
   predecessor, and the to digest is the target in `db/schema/schema.sha256`.
   See `internal/schema/migrations.go` for the exact format. Even a fragment
   rename changes the source digest and needs a step. Never edit, renumber or
   recompress a published step or snapshot to make the chain fit. Coordinate
   with the maintainer if the predecessor moves before the step is published.
4. **Generate and stage together.** Use `just gen-store` if new query methods
   are needed before the Go code can compile, then `just gen` to regenerate
   the committed artefacts. Stage the fragment, migration, prior snapshot and
   digest sidecar as real Git blobs. Intent-to-add does not record their bytes.
   `tools/migrationcheck`, called by `just gen-check`, compares the index with
   the worktree and checks the transition against the predecessor, including
   the exact expanded snapshot and the unchanged historical inputs.

## Prove the upgrade without touching live data

Use the real PostgreSQL fixtures in `internal/schema/` as the model for a
schema-change proof. The suites under `internal/schema/fingerprinttest/`
compare the catalogue reached from each predecessor with fresh catalogues at
both the immediate target and the final schema. For a data change, add a
focused fixture that seeds synthetic predecessor rows and asserts what must be
preserved, transformed or refused. Clean generation and matching fingerprints
alone do not show that a backfill handled the right rows.

Keep migrations compatible with the runner's transaction
boundary and review lock duration, not just statement duration.
