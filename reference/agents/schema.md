# Schema

- `db/schema/<12 digits>_*.sql` fragments apply whole to an empty database; an existing database
  walks forward through the immutable `db/migrations` chain. **A `db/schema` change needs a matching
  `db/migrations/NNN_*.sql` step** with its `from-digest`/`to-digest` header and the gzipped prior
  snapshot under `db/migrations/snapshots/`. An unknown digest, a gap or fork, or an altered prior step
  is refused. A schema change is not a reason to drop a database.
- Fragment numbers (`db/schema`, 12 digits, append-only) and migration ids (`db/migrations`, a
  separate three-digit registry, immutable once pushed) are allocated by a
  maintainer when a change is ready to merge. Allocate fragments above the greatest ordinal; never
  reuse one or add a two/three-digit fragment name.
- A fragment's name is part of the digest, so a rename needs its own ledger step.
- **A new audit event** needs one row in `audit_event_types`, a CHECK on `audit_events` that owns the
  name and holds its actor, subject and data rule, and the Go name in `KnownFoundationEventNames`.
  A CHECK returns true for a name that it does not own. Never restate another family's check. See
  `docs/design/audit-event-types-table.md`.
- `DO $$ ... END $$` hides DDL from sqlc; use plain DDL.
- `db/schema/embed.go` and `schema.sha256` are generated once, at the end. Bootstrap new sqlc
  methods with `just gen-store` before `just gen`; never hand-patch generated queries.
