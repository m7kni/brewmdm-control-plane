# Persistence and code generation

PostgreSQL holds authoritative state. Keep writes that must succeed or fail
together in one transaction. `internal/store` provides transaction and database
time helpers; the domain owns the write and its invariants.

## Schema

Start at `internal/schema` to trace startup checks. See
[Data model and migrations](data-model.md) for the fresh and forward
paths, how the runner chooses a path, and why it never loads predecessor
snapshots. Follow the repository's schema contribution rules in `AGENTS.md`
for numbering and custody.

## Queries

Edit SQL in `db/queries/`, not generated Go. `sqlc.yaml` maps query inputs and
the schema to typed packages under `internal/store/`. `internal/dbquery`
generates the query registry separately, from that generated code and from the
SQL literals in handwritten Go code.

![Query generation. sqlc reads the query SQL and the canonical schema and writes the typed store packages. The query registry generator then reads those packages, and the SQL literals in handwritten Go code, and writes the generated query registry.](../../docs/assets/diagrams/query-generation.svg)

For generation commands and what CI checks for drift, see `gen-store`, `gen`
and `gen-check` in `justfile`.

## Protocol

The protocol repository owns wire shapes and numeric limits. Changing a local
constant is not a protocol change. The control plane consumes one pinned
revision, and the pin must agree between Go module metadata and CI. Follow
`AGENTS.md` for the repin procedure rather than copying the pin or limits into
prose.

## Database tests

`internal/testdb` owns the PostgreSQL container lifecycle for integration
tests. Test binaries that start a test database use its `TestMain` hook so
the database is stopped when those tests finish.
