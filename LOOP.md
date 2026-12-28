# Loop: brewmdm-control-plane
guarded-paths: db/schema/**, db/migrations/**, internal/auth/**, internal/authz/**, internal/apitoken/**, internal/access/**, internal/devauth/**, internal/config/**, internal/oidc/**, internal/scim/**, internal/httpapi/*oidc*, internal/httpapi/*scim*, internal/httpapi/*session*, internal/httpapi/*step_up*, internal/httpapi/mdm_filevault_reveal*, internal/httpapi/mdm_activation_lock*, internal/mdm/filevault/**, internal/mdm/activationlock/**, web/src/features/auth/**, web/src/lib/step-up.ts, web/src/lib/identity-provider-step-up.ts, cmd/brewmdmd/**, workers/email-inbound/**, .github/workflows/**, justfile, Dockerfile, LOOP.md
tier: guarded
gate: just check
ci-required: ci-success, pr-metadata-success
ci-budget: 18m
ci-status: just ci-status {sha}
  0 green, 1 red, 2 pending or unread.
release-on-push: yes
deploy-on-push: yes
deploy-verify: none
reviewer: codex
grafana-stack: none
tracker: github
landing: pr

For the maintainer's agent runs. Contributors need only `AGENTS.md` and `CONTRIBUTING.md`.
Server, deploy, credential and workstation details are not in this repository. The root reads them in
`LOOP-NOTES.md`, an untracked file in the maintainer's primary checkout, and puts what a lane needs in the brief.

This repository is public. Author commits with a GitHub no-reply address. Run `python3 .github/privacy/sweep --base
origin/main` before pushing, and `--files <body>` on the text of each issue, comment and pull request. Describe no
unfixed weakness in public. CI runs on GitHub's hosted machines, which are small: a test that builds a program inside
a time limit can fail there. Issue numbers from before 24 December 2026 belong to an earlier private tracker.

Gate env is process-local (in `gate:` rows). The gate is hosted CI: `just check` is the fast set, and its verdict is `ci-success` on the pull request (pushing the branch runs it). CI waits: auto-merge waits for required checks, so arm and move on. Wait (the run's one `run-drive wait`) only when the next step needs the result: a red proof, an open stacked base, a repair log, a deploy or preprod proof of a merged change, or the closing `ci-required:` check. Main between landings: before each landing read main's latest required-check state once, never waiting; red main takes only its fix or a listed flake with an open fix issue; at stop check `ci-required:` once on final main. The final multi-platform image build and publish still run on `main` (`main-<sha7>`), and a preprod or prod deploy needs the PR checks only (plus the published `main` image). `ci-success` requires the fast set for the changed paths: build, lint, generated-file and web unit checks, the Go guards, race tests for changed packages and their direct importers (`Go fast tests`), the `Console browser smoke`, and the `Go race tests` shards (the `go-test-race` matrix in `.github/workflows/ci.yml`) when the scope says split or full. Docs-only PRs skip non-docs jobs (any change to `docs/` or `AGENTS.md` runs `Documentation tests`), and non-web / non-Python PRs skip their unrelated checks. The full Go race suite and repository readers run nightly (`nightly-full.yml`), outside `ci-success`: a failed night updates one open issue and blocks nothing. Browser behaviour beyond the smoke is not proved by this gate.

The pre-push hook skips delete-only pushes and otherwise runs `just privacy` and then
`just check-loop-push`, for the branch diff, changed-file formatting, light lint and local generated-file
checks. Run `just _web-deps` first in a fresh worktree with console changes. Lanes run `just check-loop-push` after committing and before returning `candidate`;
if it flags stale `dbquery` (`internal/dbquery/queries_generated.go`) or `sqlc` outputs, run
`just gen-store` (or the fix recipe printed on stderr) and commit or amend the generated files before
returning. Hosted CI runs the tests and full regeneration.
Agents never pass `--no-verify`.

Red proof runs in hosted CI, started by the root. For non-test-only hosted red proofs or focused package runs against a branch or SHA, dispatch `.github/workflows/red-proof.yml` for Go (`gh workflow run red-proof.yml -f ref=<branch> -f package=<pkg> [-f run_pattern=<re>] [-f count=<1-20>]`) or `.github/workflows/red-proof-web.yml` for Web and worker tests (`gh workflow run red-proof-web.yml -f ref=<branch> -f target=<path> -f runner=node|vitest|playwright [-f run_pattern=<re>]`) instead of the full CI matrix. Open the real PR ready at the same time with `--no-auto` and arm it once the red run fails for the right reason. Local test runs are not a red proof.

Give one lane the inputs and outputs of each shared generator such as OpenAPI or sqlc. For a
regression, return the comparator and fix SHAs with the Go package or Web target, runner, filter
and expected failure so the root can start both focused runs at handback. Keep the branch and
worktree through merge. Resume repairs there with the failing job and the current PR head.

Re-sync per run.md plus: `db/schema/` and `db/migrations/` (the migration sequence), generated OpenAPI, and `cmd/brewmdmd/` composition.

## Schema dispatch

- At dispatch the root fetches `origin/main`. Check the migrations on `main` and
  in open branches, pick the next contiguous three-digit migration ID and each new 12-digit
  fragment ordinal, and record them with `run-drive reserve` (run-reference.md), which refuses a
  number already reserved. Give the lane its reserved numbers in the brief.
- Batch migrations for the whole run, not only at its start. Migrations land one at a time in ID
  order, so each separate one delays every schema change behind it. Before you reserve an ID, and
  each time a lane returns a schema change, list every open branch, draft and other session that
  has or will soon have one. When two or more wait, one lane puts all their schema into one
  schema-only migration that lands first. Aim to have that foundation up in the first 20 minutes.
- A grouped migration only adds or widens, so that it is safe with the code on `main`. A drop, or a
  data change that needs the new code, stays in a later migration, grouped with others of its kind.
  Do not hold a finished group for a change that is not ready: that one joins the next group.
- The features then carry no `db/` change and land in any order. Their branches may sit on the open
  group's head, so that CI and review run before it lands. Never stack one schema PR on another
  against `main`: open each from fresh `main`.
- Recheck the predecessor before the first push. If it moved, stop and plan a fresh step from
  current `main`. Never renumber a pushed migration at landing. Its ID is hashed into the step,
  and its snapshot must match the exact predecessor. See [schema custody](reference/agents/schema.md).

## Queue

Prepare a spare wave of independent `ready` issues outside the active migration sequence,
generated files and composition root. Refill from it while those changes land. Track environment
pin PRs and deployment readbacks separately from feature proof. Only work that needs the deployed
revision waits for it.

Before dispatch the root runs `just loop-renovate hold codex/run-YYYYMMDD-N`, checks main and
keeps the receipt in the run folder. The temporary `loop-renovate-hold` label blocks new bot
heads at `ci-success`. Existing ready bot PRs become drafts so an already green head cannot land.
At stop or on a failed launch run `just loop-renovate release codex/run-YYYYMMDD-N`. It restores
readiness, re-arms only previously armed, unchanged heads and reruns held sentinels. Check any
in-flight sentinel afterwards and rerun its job if it saw the hold during release.

- The queue is open GitHub issues labelled `ready`. The retired board is not queue input.
- Never queue the Dependency Dashboard (#28) or a `blocked`, `needs-owner` or `needs-triage` issue.

A push to main publishes image to ghcr; a push touching `workers/email-inbound/`
or `.github/workflows/worker-email-inbound.yml` deploys the production Cloudflare Worker.

## Traps

- **Landing under `workers/email-inbound/` or its workflow deploys the production Worker**
  (`wrangler deploy`); do it only when the run's named work includes that deploy, and otherwise park
  it (run.md).
- **Protocol work needs a clean checkout:** a preflight refuses the dirty primary; use an `origin/main` worktree.
- **A protocol repin touches `go.mod`, both `go.sum` lines and the SHA pins in `ci.yml`, `.github/actions/console-browser-tests/action.yml` and `.github/actions/go-test-env/action.yml`** (AGENTS.md), and
  lands as a pull request, as do the protocol and macos-agent changes beside it. A preprod or prod
  pin in `brewmdm-environments` is one pull request (`Task: none, <env> pin`) with auto-merge; never a push.
- **Before pushing to a branch with auto-merge on, run `gh pr merge <n> --disable-auto`.**
- **`GOFLAGS` appends `-tags=http2legacy`;** a caller `-tags` is refused. A `(cached)` repeat proves nothing.
- **Never put a checkout in `/private/tmp`;** worktrees go under `../worktrees/`, beside the primary checkout.

## Mutexes

Changed-file formatting and light lint only (`gofmt -s -w`, `prettier --write`, `oxlint` on changed files, plus `just --fmt` if `justfile` changed) may run locally before pushing; no tests, no compiles (except committed generation, see Lane brief), no typecheck (`tsc`/`go vet`), no full-repo lint, and no local-load or concurrency caps. Keep tests, compiles, full lint, Docker/`testdb`, `-race` suites, Playwright browser tests, and builds in hosted CI (`ci-success` on the pull request, and the full Go race suite and repository readers in `nightly-full.yml`).
A sibling repository's gate is its own hosted CI (`ci-success` on its pull request); the root runs none locally.

- **Named leases** serialise specific lanes: profiles-and-validator, and command/postgres.
- Each lane gets its own Postgres database and build directory per worktree. Shared and generated
  registries (HTTP router, `cmd/brewmdmd/*.go`, service composition, generated OpenAPI, store and
  schema) are edited only inside a lane's own worktree and integrated by the root in landing order.

## Lane brief

- Write source. Changed-file formatting and light lint only (`gofmt -s -w`, `prettier --write`, `oxlint` on changed files) may run locally before pushing, with no tests, compiles, typecheck, full-repo lint, or load/concurrency caps; tests, compiles, full lint, Docker/`testdb`, `-race`, Playwright, and builds run in hosted CI (`ci-success` on the pull request); committed generation may run locally in bounded batches even though it may compile.
- After committing and before returning `candidate`, run `just check-loop-push` (after `just _web-deps` when console files changed). If it flags stale `dbquery` (`internal/dbquery/queries_generated.go`) or `sqlc` outputs, run `just gen-store` (or the fix recipe printed on stderr) and amend or commit the regenerated files before returning.
- Deploys, releases, remote access, credentials and Apple-facing calls stay with the root.
- Use only the schema fragment and migration id the brief pre-assigns; any other stops the lane.
