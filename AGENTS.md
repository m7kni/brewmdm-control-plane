# BrewMDM control plane

Go server, Postgres and React console. The primary repo. Work is in open issues.

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.
<!-- END vended: rknightion/.github -->

Use the terms in `docs/glossary.md`, the one glossary. It is published: add or change a term there, at most 30
in all, never in a second list. Wording rules for console text are in `docs/console-copy.md`.

## Standing product constraints

Read `docs/decisions.md` before changing product behaviour, defaults or who may do what.

That page is allowed here and kept current. It overrides the vended `repo-conventions` ban on `decisions.md`
files, which still applies to audit ledgers and reports. Add an entry only when the owner ruled it, it affects
more than one feature, someone might well do otherwise and no code, test or design document holds it. Date it.
When a decision changes, replace the entry. It is published, so write it for any operator.

The limits below apply whatever the task:

- **Never name a competing product** in code, comments, commits, docs, tests, fixtures, tasks or UI prose.
  Keep, but do not extend, the one external-manager name (protocol schema, `workbrew_version` column, OpenAPI
  output, device-detail badge). Name a vendor BrewMDM integrates with (Intune/Graph) plainly.
- The root helper signs and does nothing else: no command execution, no Homebrew mutation. Homebrew never runs
  as root: remote Homebrew operations go through the containment coordinator, on the service account.
- Approved admin scripts on macOS run as root by default through the separate `brewmdm-script-runner` root
  job (`Launchd/uk.brewmdm.scripts.plist` in `brewmdm-macos-agent`), which verifies the server's signed work
  itself and trusts nothing the service account can write. Linux devices receive no managed scripts.
- On Ubuntu hosts, a separate root job is permitted solely for server-signed, reviewed Ubuntu security update
  lists (decided 28 December 2026). It runs only the system package manager where the host's administrator has
  switched it on locally (off by default) and takes no commands, sources or flags from the server. The signing
  helper, the Homebrew service account (`brewmdm-formula`) and the Mac agents gain no new rights. Add no other
  path to root and no other Mach service.
- Never attempt Secure Enclave custody of BrewMDM's own keys (`HardwareBound` or `Attest` in an ACME payload is fine).
- The companion executes nothing, and cask install stays fail-closed.
- Apple developer account, signing configuration and key custody: touch nothing.
- Secrets never go in source, argv, logs, URLs or evidence. Reference by path; mask by key name, never by
  matching inside a value.
- `*-limits.v1.json` files are the only source of any numeric protocol bound.
- Never wipe a staging or evidence-bearing database unless the loop's authority says so.
- Never add local sign-in, bootstrap or recovery routes to the serving composition, or recover an outage with
  local authentication, database edits or a reset. Keep `TestDevelopmentAuthenticationRuntimeIsAbsentByDefault`
  and `TestDevelopmentAuthenticationRuntimeRefusesProductionIndicatorsBeforePublishing` passing.
- Before designing or changing a feature, read how established MDM products do it in their public
  documentation and follow them. Ask the owner when that cannot settle it, or before a choice that is hard to undo
  (unattended: park it with a recommendation). Keep vendor comparisons out of the repository.
- Accessibility is not a priority: spend no effort on it unless the owner asks.
- `docs/` pages named in `docs.toml` are public: no private hosts, accounts, paths or work-tracking detail.
  Private repositories keep their docs in the repository.

## Protocol pin

Use short protocol SHA prefixes in prose. Read [pin locations and checks](reference/agents/protocol-pin.md) before
updating the protocol in Go modules, CI workflows and shared actions.

## Task interface

- `just check` (no arguments) is the fast gate every pull request, main push and landing passes:
  build, lint, generated-file and web unit checks, the Go guard tests, race tests for the changed Go
  packages and their direct importers, a short functional browser smoke and the image. It must pass
  in hosted CI before merge. Run targeted checks locally and name any gaps. `just check-full` is the old full gate,
  on demand. CI also runs `just test-docs` for any change to `docs/` or this file. A pull request also runs, whatever it changes, the
  tests in `internal/gaterecipe/go-guard-tests.txt`, among them every test that reads another package's sources,
  and the repository readers when a path outside the Go tree changed. The full Go race suite runs nightly.
  A stage deploy needs the PR checks only. Browser coverage beyond the smoke is not a landing proof;
  report a named browser acceptance case as not run rather than inferring it from the smoke. `just ci` adds the Linux-only
  SBOM validator. For a local image build, supply a protocol Git checkout containing the `go.mod`
  pin beside the worktree (`../brewmdm-protocol` or `../protocol`) or a `brewmdm-protocol` checkout
  beside the primary checkout. An extracted tree cannot supply the pinned Git object.
  `PROTOCOL_CONTEXT=` is stale.
- The image ships the licence text of every Go and npm dependency (`web/third-party/`, linked from
  Settings > System). After adding or removing a dependency, or when `just notices-check` fails, run
  `just gen-notices` and commit the result. Read the terms of any licence it refuses before allowing it.
  On a Renovate branch `renovate-notices.yml` commits them; `renovate.json` lists that commit's author
  so Renovate can still rebase the branch.
- Read [Go tests and fixtures](reference/agents/go-tests.md) before choosing shards, changing gates or database tests,
  staging migrations, regenerating code, building the console bundle or diagnosing a gate failure.
- The gate is hosted CI: push the branch and judge `ci-success` on the pull request. Locally run the
  narrow tests for what you changed (`just test-go-package <package>`, `just check-fast`); the full Go
  race suite runs in `nightly-full.yml`.
- `.githooks/pre-push` runs `just privacy` and `just check-loop-push` only. It runs while the connection
  to GitHub is open, so keep anything slow out of it.
- Slow tier, nightly or when a change asks for it: `just test-go`. Never trim migration proofs or raise
  runtime budgets to fit the 15-minute per-package test watchdog.
- Run `just` with stdin from /dev/null. `[confirm]` recipes are destructive: ask first, and never
  pass `--yes` or `JUST_YES=1`.

## Python tooling

Install uv before `just setup`. The locked Ruff and ty checks use Python 3.15 and run as part of
`just check`. Keep the vended Ruff base unchanged. The Linux gate shutdown helper and its fixtures
still run with the runner's `python3` (minimum 3.9 for the pidfd APIs), so the gate can stop and reap
its own processes without relying on a virtual environment. The hub-owned privacy sweep stays
independent of this Python project.

Only signal an owned process through a verified pidfd. Numeric PID or process-group signals can
reach unrelated work after a PID is reused or a process joins a group. Keep lint waivers coded and
explain each one on its line. Do not apply blanket unsafe fixes or narrow a catch just to satisfy
`BLE001` or `S110`. Keep and test the documented error behaviour.

## Apple beta seeds

Serve Apple's pinned public release using the target's release eligibility rules. Read
[seed review and eligibility](reference/agents/apple-seeds.md) before changing Apple beta
support or adopting release metadata. The [Apple beta support guide](docs/apple-beta-support.md)
records the current pin and device evidence.

## Schema

Every schema change needs a matching migration. Read [schema and migration rules](reference/agents/schema.md)
before allocating a number, changing a fragment, generating queries or preparing a migration.

## Owner API header contracts

Read [request headers and iOS Settings rights](reference/agents/device-requests.md) before changing owner or enrolment calls,
device fixtures, or Settings eligibility, and when diagnosing a 400 or 401.

## Reachability

A console feature that compiles and passes tests may still be unreachable. Prove the entry point
resolves (route, nav item, link), not just that the page renders when navigated to directly.

With MDM configured, Enrolment > Automated > Manage ADE token uses six onboarding routes.
Keep `TestADEOnboardingProductionRoutes` and `TestADEOnboardingRealHTTPServiceClientLifecycle` green.
Use synthetic material for upload, refusal and activation proof. A browser fixture cannot establish CMS
qualification or provider behaviour. Never replace a live ADE token for a deployment check.

## Tracking work

Work is tracked in this repository's GitHub issues. An issue's body is its contract: the outcome and
an `Acceptance criteria` list of `- [ ] ACn` lines.

- A pull request body says, on a line of its own, `Closes #N` with the `Acceptance evidence` table
  from `.github/pull_request_template.md` (one row per AC of each closed issue), `Refs #N` when it
  only relates to an issue, or `Task: none, <reason>` when there is no issue. The `ac-evidence` job
  in `.github/workflows/pr-metadata.yml` checks every pull request, and `pr-metadata-success` covers it.
- Board ids such as `BMC-0005` in code, tests, commits and docs, and `#N` references there, point
  at an earlier tracker that is not public.
- Never delete an issue.
- Issue bodies and comments carry no credentials, account ids or private addresses. Write the shape,
  not the instance.

## Deeper references

For a change that crosses a process, protocol or storage boundary, start at
`reference/agents/architecture.md`; it links the data model, migration and code generation notes.

`AGENT-NOTES.md` holds narrow notes. Read its section before:

- changing migration timeouts or the runner: "Migration runner bounds";
- allocating or renaming a schema fragment: "Schema fragment numbering detail";
- touching Go test timeouts, or adding a test to `internal/mdm/checkin` or `internal/httpapi`: "Go test watchdog";
- for device, identity and migration fixtures, profile writes, console tests,
  mirror changes, use [the notes index](reference/agents/fixtures.md).
