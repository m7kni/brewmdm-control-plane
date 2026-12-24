# Go test selection, fixtures and generated files

- `just test-docs` runs the tests that read `docs/` or `AGENTS.md`: those in
  `internal/gaterecipe/docs-tests.txt` and all of `internal/config`. CI's `Documentation tests` job runs it
  for any change to those paths, since a documentation-only pull request skips the other Go jobs.
- `just test-go-fast` runs the guards in `internal/gaterecipe/go-guard-tests.txt` (role-name, route
  authority, dark ADE routes, development authentication, migration custody and schema, and every test
  that reads the sources of another package, which the scope below cannot select; each must pass
  by name), then what `just test-go-scope` selects: changed packages, their direct importers, and the
  repository readers when a path outside the Go tree changed. A `go.mod` or `go.sum` change adds the
  packages whose test binaries reach a module whose require, replace or `go.sum` lines changed. A
  change under `db/schema/` or `db/migrations/` (snapshots and `schema.sha256` included) adds the
  schema set in `internal/gaterecipe/race-schema-set.txt` (`internal/schema/...` with every
  fingerprint shard, `tools/migrationcheck`, `db/schema`, `db/migrations`, `internal/dbquery`)
  instead of those packages' direct importers, and the whole suite waits for the
  nightly. It fails closed to the whole suite when the change set cannot be known, when
  `go.work` or `sqlc.yaml` changed, when a schema set entry names no package, when `go.mod` changes
  any other directive, or when a changed file under the
  Go tree is in no package. A selection
  weighing over 300 s in `go-package-seconds.tsv` (`go_fast_split_seconds`) is `split`: a local `just test-go-fast` runs it
  in one job. CI runs the guards across the `go-test-guards` matrix and the selection across the race shards
  (`just test-go-scope-shard`; their number is the `go-test-race` matrix in `.github/workflows/ci.yml`,
  and the nightly's is the same). For a `targeted` selection CI runs the selection in `go-test-fast`
  alongside the guard matrix. Each guard package has one runner, including packages added to the list
  later. On a main push CI runs a
  `targeted` selection, and a `split` one up to 1800 s (`go_fast_wide_seconds`) in the shards; anything
  wider is `deferred` to the nightly, with the guards still run. Shards balance serial units (declared
  whole packages, checkin lists and the parts of `internal/schema`, `cmd/brewmdmd` and `internal/httpapi`,
  which each go to separate shards) at
  `go_shard_serial_factor` times their seconds.
- On a self-hosted runner the Go jobs can share a cache on the host. On GitHub-hosted runners only
  `go-test-cache.yml` on `main` saves compiler output. The race shards share one archive. The plain
  archive holds build output, lint exports for the test variants, golangci-lint analysis and checked,
  versioned tool binaries. Its key refreshes weekly. Race entries contain compiler output only.
  The writer checks both the compiler and repository totals and gives race builds first use of
  the budget. On a miss, the jobs compile what they need and verify the tool versions.
- `just check` runs its cheap legs in order and stops at the first failure, then runs `test-go-fast` and `image` side by side; a failure in one
  stops the others. `just check-full` uses `test-go` instead of `test-go-fast`. `test-go` stops at its
  first `FAIL` package. `GATE_FAIL_FAST=0` runs every package (the CI race job sets it, so CI still
  reports every failure); `GATE_HEAVY_SERIAL=1` runs the heavy legs one after another. Neither
  changes what is tested. `test-console-smoke` is the gate's only console end-to-end browser leg.
  The web unit checks still run, including the ones that use Chromium. See `AGENT-NOTES.md`, "Console smoke in CI".
- `testdb infrastructure fault` means the container failed to boot or stop. `testdb: the shared
  PostgreSQL test database stopped answering` means a ping went unanswered: a stalled container or
  tests that exhausted its connections. Read the first cause in the package before rerunning anything.
- Only `internal/testdb` starts a PostgreSQL server, one for each test binary.
  `TestOnlyTheHarnessStartsAPostgreSQLServer` fails for any other file that could start one.
- Every test binary that reaches `testdb.Start` (directly or through `fingerprinttest`) needs
  `func TestMain(m *testing.M) { testdb.Main(m) }`; `Start` fails without it. `Main` stops the
  binary's PostgreSQL container when its tests end: CI runs with the testcontainers
  reaper off (`TestHostedGoTestEnvironmentsDisableRyuk` pins it), so a container left to the reaper lives until the whole gate ends. The shard and
  split-suite guards accept that `TestMain` and no other. Test PGDATA is tmpfs.
- `Main` lowers `-parallel`, which defaults to the CPU count, to the number of harnesses that may be
  open (`maxOpenHarnesses`). Without it, a test on a many-CPU host waits for a database while its
  context deadline runs.
- Every process runs under OIDC session authority, tests included, so a seeded person needs a provider
  identity. After the fixture inserts its user and session, call `testdb.SignIn(ctx, t, pool, sessionID)`.
  For a person who acts without a session, such as the Owner behind an agent credential, call
  `testdb.EnsureIdentity(ctx, t, pool, userID)`. Both need the complete schema.
- The console bundle is build output: `internal/webui/dist` is gitignored and never committed. `just
  build-web` writes it; `just bundle-check` (in the gate and CI) builds it and tests the embedded
  server with the `console_bundle` tag, which the image also uses. Without that tag a binary compiles
  but its server refuses to start.
- `gen-check` compares the generated files' hashes before and after regenerating,
  not `git diff`: a new file added intent-to-add (`git add -N`) is a change to `git diff` even when
  regenerating leaves it as it is.
- New migration SQL, prior snapshot, schema fragment and digest sidecar must be real staged index
  blobs before you push. Intent-to-add is not sufficient for migrationcheck's index/worktree
  custody comparison. Stage the exact approved inputs; never disable that guard to obtain a pass.
- If an integration proof invokes a nested `just` helper that must build without the outer Go test
  tags, remove inherited `GOFLAGS` only for that helper subprocess. Preserve the outer test's
  required tags, race/uncached flags and budgets; do not clear flags across the whole proof or gate.
  A recipe test in `internal/gaterecipe` that calls `just` gets its environment from `recipeEnv`; run a
  new one once with `GOFLAGS=-tags=http2legacy` set, as `just test-go` runs it, before pushing.
- Split gates: `just check-without-go` plus `just test-go-fast` cover exactly what `just check` does, and
  `just check-full-without-go` plus `just test-go-shard <i> <n>` for every i from 1 through n cover exactly
  what `just check-full` does, as separate runs. Refresh
  `internal/gaterecipe/go-package-seconds.tsv` from a passing CI log when the shards drift apart.
- `just test-two-nodes` (Linux, Docker; hosted in `two-nodes.yml`, nightly and on demand) builds the image and runs two
  nodes behind a strict round-robin front, then kills the one that holds the maintenance lease. It does this once on
  shared package directories and once on an S3-compatible bucket that a throwaway container serves. It tests the loss
  of a node only. The database is a single server: a deployment supplies its own highly available PostgreSQL, and no test here
  covers losing it. When you add a step to an enrolment, add it to the journey in
  `cmd/brewmdmd/two_node_journey_test.go`, so that the step is proved to work when the next request reaches the other node.
