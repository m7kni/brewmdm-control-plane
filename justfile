set shell := ["bash", "-euo", "pipefail", "-c"]

# Go 1.27 otherwise routes x/net HTTP/2 through the standard library wrapper,
# which does not expose a semantic GOAWAY error to the push retry classifier.
# Append rather than assign: a bare `export GOFLAGS := "..."` discards whatever
# the caller set, so `GOFLAGS=-count=1 just test-go-package ...` silently ran
# against the Go test cache and every repetition after the first was a no-op.
# A caller-supplied -tags is refused rather than appended to, because Go takes
# the LAST -tags in GOFLAGS and one of the two would be dropped with no message.
# The caller's own GOFLAGS, handed back to the nested `just` calls below, which would refuse the
# -tags this file adds.
caller_goflags := env('GOFLAGS', '')

# File snapshot tools for gen-check. Neither stat form follows a symlink by default.
sha256 := if os() == "linux" { "sha256sum" } else { "shasum -a 256" }
stat_mode := if os() == "linux" { "stat -c %a" } else { "stat -f %Op" }
export GOFLAGS := if env('GOFLAGS', '') =~ '(^|\s)-tags([=\s]|$)' { error("refusing a caller -tags: Go keeps only the last one, so http2legacy would be dropped") } else { trim(env('GOFLAGS', '') + " -tags=http2legacy") }

# Bounds how many package binaries run at once, and therefore how many PostgreSQL
# containers exist at once. internal/testdb boots ONE container per test binary and
# serialises access within it via the testing.T.Setenv interlock, so the concurrency that
# hurts is across packages, not inside one. Sharing a single container across packages
# would be faster and is WRONG: the Setenv interlock only serialises within a process, so
# two package binaries would Reset the same cluster at the same moment. Cap the packages instead.
# test-go runs declared whole packages serially after the main run, then internal/mdm/checkin
# shards. These phases never overlap, so the peak stays the larger of gate_test_p and the
# number of checkin shard lists (three).
gate_test_p := env('GATE_TEST_P', '4')
# Caps how many internal/schema parts run at once in test-go-repo-readers. Each part
# already runs parallel DDL tests against its own PostgreSQL container, so stacking multiple
# schema containers on a 4-vCPU runner oversubscribes CPU and trips 30s/120s DDL deadlines.
gate_schema_p := env('GATE_SCHEMA_P', gate_test_p)

# The per-package go test timeout for test-go (and so test-go-shard). It guards against a hung
# package, not a slow one. CI raises it for small runners, where internal/schema
# alone can pass 15 minutes under -race.
go_test_timeout := env('GO_TEST_TIMEOUT', '15m')

# internal/mdm/checkin took 683 to 892 s under -race on a CI host against the 900 s
# per-package watchdog, almost all of it serial full-schema applies on one PostgreSQL
# container. Its tests read unexported state, so they cannot move into other packages the
# way internal/httpapi's did. test-go instead runs it as one `go test -run` process per list
# under checkin_shard_dir, each with its own container and its own watchdog, after the other
# packages: starting them beside a -p 4 run put seven race binaries and databases on the CI
# runner at once and it was lost. TestShardsCoverEveryRunnableFunctionExactlyOnce in internal/mdm/checkin/shardguard keeps every test in one list.
checkin_package := "github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
checkin_shard_dir := "internal/mdm/checkin/testdata/shards"

# Packages scheduled alone outside the main package peak. Each remains one
# scheduling unit each so every caller keeps the same coverage, but run as several processes with
# separate watchdogs: each migration adds a serial proof to internal/schema, and as one or two
# processes it reached the 30 minute watchdog on a loaded host (CI runs 46405750804 and
# 46412675048); cmd/brewmdmd reached 407 s as one binary. When a part nears its watchdog, add one
# here and its row in go_package_seconds. Split internal/httpapi across runners so its whole
# 481 s of recorded tests does not set the earliest finish for every reader shard.
schema_package := "github.com/m7kni/brewmdm-control-plane/internal/schema"
schema_test_sources := "internal/schema"
schema_parts := "1 2 3 4 5 6"
brewmdmd_package := "github.com/m7kni/brewmdm-control-plane/cmd/brewmdmd"
brewmdmd_test_sources := "cmd/brewmdmd"
brewmdmd_parts := "1 2 3 4"
httpapi_package := "github.com/m7kni/brewmdm-control-plane/internal/httpapi"
httpapi_parts := "1 2 3"
whole_go_packages := brewmdmd_package + " " + schema_package + " " + httpapi_package

# Recorded seconds per Go test package (and per checkin list, as checkin:<name>) on a CI host,
# used only to balance `just test-go-shard`. Refresh it from a gate log's `ok` lines when the
# shards drift apart; a package it does not list counts as 30 s.
go_package_seconds := "internal/gaterecipe/go-package-seconds.tsv"

# Packages whose tests read repository files beyond Go sources and db/; see the file's header.
race_repo_readers := "internal/gaterecipe/race-repo-readers.txt"

# The guards just test-go-fast runs whatever a change touches: <package dir> <test name> <source|race>.
go_guard_tests := "internal/gaterecipe/go-guard-tests.txt"

# The tests outside internal/config that read docs/ or AGENTS.md: <package dir> <test name>.
docs_tests := "internal/gaterecipe/docs-tests.txt"

# The packages test-go-scope adds for a db/schema or db/migrations change; see the file's header.
race_schema_set := "internal/gaterecipe/race-schema-set.txt"

# Past this many recorded seconds a selection is too long for one job: test-go-scope says split,
# so CI runs the selection across the race shards side by side instead of in Go fast tests
# alone. In Go fast tests a selection runs its main packages together and then each declared whole
# package (internal/schema's and cmd/brewmdmd's processes among them) one after another: in CI the
# repository readers' 910 s selection took 23 to 59 minutes there (CI runs of 2026-11-27 and 28),
# against a shard's own cost of under a minute (checkout and setup 11 to 20 s on the pool cache).
go_fast_split_seconds := "300"

# Past this many recorded seconds a main push leaves a split selection to the nightly
# (test-go-scope prints "main-push deferred"); up to it a main push runs the selection across the
# shards, as its pull request did.
go_fast_wide_seconds := "1800"

# What a serial unit (a declared whole package, an internal/schema part, a cmd/brewmdmd part or a
# checkin list) weighs against a main package when test-go balances shards. A shard runs its main packages together
# (-p gate_test_p) and its serial units one after another, so a serial unit's recorded seconds cost
# more shard time: fitted over the 12 CI race shards of run 49050917045 (13 December 2026, after
# parallelising the StartWithSchema suites and fingerprinttest), the -p 4 main pool achieved 2.3x to
# 3.0x effective parallelism (median 2.8x, mean 2.7x), so 2.6 keeps serial-heavy and main-only shards
# close in wall time without overloading main-only shards. Balancing only; it never selects coverage.
go_shard_serial_factor := "2.6"

# Pinned developer tooling, and the single source of truth for all three
# versions. CI installs a missing tool at the version here and fails if the
# one on the runner differs.
#
# scripts/cloud-environment-setup.sh carries the same three versions because it
# is pasted into a cloud agent's setup field and cannot read this file. Renovate
# manages that copy through its own custom manager in renovate.json, so both
# move in one PR; do not bump either by hand.
# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2
golangci_version := "v2.16.0"
# renovate: datasource=go depName=github.com/sqlc-dev/sqlc
sqlc_version := "v1.32.0"
# renovate: datasource=github-releases depName=jdx/arbitre
arbitre_version := "3.3.0"
# just: the runner image carries it and is the only pin CI checks (workflows assert that just is
# the image's copy, not a version). This value drives cloud setup and fmt-check's local warning.
just_version := "1.58.0"

# Where provision-linux-tools.sh materialises the checksum-locked SBOM validators.
sbom_tools_dir := env('RUNNER_TEMP', '/tmp') / "brewmdm-sbom-validators"

# Local tool installs managed by just recipes (gitignored).
tools_dir := justfile_directory() / ".tools"

# Finds and classifies the licences of the Go code we ship (just gen-notices).
# renovate: datasource=go depName=github.com/google/go-licenses/v2
go_licenses_version := "v2.0.1"
go_licenses_dir := env('GO_CI_TOOLS', tools_dir) / ("go-licenses-" + go_licenses_version)

# renovate: datasource=go depName=github.com/go-gremlins/gremlins
gremlins_version := "v0.10.2"
gremlins_dir := tools_dir / ("gremlins-" + gremlins_version)

# show the task surface
default:
    @just --list

# install pinned Go tools and lockfile-resolved Python, SPA, worker and formal-spec dependencies
setup: _web-deps _worker-deps _spec-deps _install-go-licenses
    uv sync --locked --managed-python
    go mod download
    @echo "Building golangci-lint {{ golangci_version }}. The first build can take several minutes."
    go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@{{ golangci_version }}
    @echo "Building sqlc {{ sqlc_version }}. Go can be quiet while it compiles the dependencies."
    go install github.com/sqlc-dev/sqlc/cmd/sqlc@{{ sqlc_version }}
    if ! command -v arbitre >/dev/null 2>&1 || [ "$(arbitre --version | sed -n '1{s/^v//;p}')" != "{{ arbitre_version }}" ]; then \
        gopath="$(go env GOPATH)"; \
        GOFLAGS={{ quote(caller_goflags) }} {{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} --no-deps _install-arbitre "${gopath%%:*}/bin"; \
    fi
    git config core.hooksPath .githooks

[private]
[script('bash')]
_install-arbitre dest:
    set -euo pipefail
    dest={{ quote(dest) }}
    version={{ quote(arbitre_version) }}
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)
            os=linux
            arch=amd64
            tar_sha256="6773f6aa86ec80d1a613f2b5e27e93ba54100581e36499bdffa4df9325d055f3"
            bin_sha256="8426d63c5c2cb69fbe6409685f76f45595321d6850953b9fdd15175c10517065"
            ;;
        Linux-aarch64 | Linux-arm64)
            os=linux
            arch=arm64
            tar_sha256="3e2674a588bcec47047b0a722b144e0712b04f93f629ad6ee4b0234356c37894"
            bin_sha256="b29687d486680c60fbd9157bacdbd12ceef3e4d36011541faefd18908561b64a"
            ;;
        Darwin-x86_64)
            os=darwin
            arch=amd64
            tar_sha256="7ecc7a5ddd94ab933d98d04c0f44cbc09497742201720644562634e39223b437"
            bin_sha256="5fd43f4ad114d675069209bb7d72f15ef5e83f3b405c7afa075c0486976dd9fb"
            ;;
        Darwin-arm64)
            os=darwin
            arch=arm64
            tar_sha256="0350a73ab4ee32768699dcdf3d0d89c098061762304cc693d5ae707a78a295d8"
            bin_sha256="98299c06c30795610a697243b90f20935a6b585dcf6f411cc320d47b2da1f7dc"
            ;;
        *)
            printf 'no pinned arbitre %s checksum for os=%s arch=%s; install arbitre manually\n' "$version" "$(uname -s)" "$(uname -m)" >&2
            exit 1
            ;;
    esac
    check_sha256() {
        if command -v sha256sum >/dev/null 2>&1; then
            printf '%s  %s\n' "$1" "$2" | sha256sum --check --strict
        else
            printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c -
        fi
    }
    archive="arbitre_${version}_${os}_${arch}.tar.gz"
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    curl --proto '=https' --proto-redir '=https' --retry 5 --retry-all-errors --retry-delay 2 \
        --fail --show-error --silent --location \
        --output "$scratch/$archive" \
        "https://github.com/jdx/arbitre/releases/download/v${version}/${archive}"
    check_sha256 "$tar_sha256" "$scratch/$archive"
    tar -xzf "$scratch/$archive" -C "$scratch" arbitre
    check_sha256 "$bin_sha256" "$scratch/arbitre"
    mkdir -p "$dest"
    install -m 0755 "$scratch/arbitre" "$dest/arbitre"

[private]
_install-go-licenses:
    test -x {{ go_licenses_dir }}/go-licenses || GOFLAGS= GOBIN={{ go_licenses_dir }} go install github.com/google/go-licenses/v2@{{ go_licenses_version }}

[private]
_install-gremlins:
    mkdir -p {{ gremlins_dir }}
    test -x {{ gremlins_dir }}/gremlins || GOBIN={{ gremlins_dir }} go install github.com/go-gremlins/gremlins/cmd/gremlins@{{ gremlins_version }}

# The cheap legs run first, in order, and the first failure stops the gate within minutes; the
# targeted Go race tests (test-go-fast) and the image build then run side by side. The full Go race
# suite runs nightly (.github/workflows/nightly-full.yml), or on demand: check-full.
# THE GATE: the fast set every pull request, main push and landing passes
[group('check')]
check: fmt-check test-authority-inventory gen-check notices-check lint typecheck build bundle-check test-console-smoke test-web test-worker test-python spec-check (_check-heavy "test-go-fast image")

# The cheap legs, then the whole Go race suite and the image build.
# the full gate, on demand
[group('check')]
check-full: fmt-check test-authority-inventory gen-check notices-check lint typecheck build bundle-check test-console-smoke test-web test-worker test-python spec-check _check-heavy

# The heavy legs run concurrently and the first failure stops the others. The default is
# check-full's Go race suite and image; `check` names its own legs. Go streams live;
# other output is buffered. GATE_HEAVY_SERIAL=1 runs the legs in order instead.
[script('bash')]
_check-heavy legs="test-go image":
    set -euo pipefail
    gate_stop_fd=
    if [ '{{ os() }}' = linux ]; then
        # The helper beside this justfile, else the working tree's own copy.
        gate_stop_helper={{ quote(justfile_directory() / "internal" / "gaterecipe" / "gate-stop.py") }}
        [ -f "$gate_stop_helper" ] || gate_stop_helper=internal/gaterecipe/gate-stop.py
        [ -n "${BREWMDM_GATE_STOP_FD:-}" ] || exec python3 "$gate_stop_helper" "$0"
        gate_stop_fd="$BREWMDM_GATE_STOP_FD"
        unset BREWMDM_GATE_STOP_FD
        trap 'exit 143' TERM INT HUP
    fi
    read -r -a legs <<<{{ quote(legs) }}
    # The cheap legs already ran every dependency; a second _web-deps would reinstall
    # node_modules under a running leg. GOFLAGS goes
    # back to the caller's value: this justfile refuses a caller -tags and re-adds its own.
    leg() { GOFLAGS={{ quote(caller_goflags) }} just --no-deps "$1"; }
    if [ "${GATE_HEAVY_SERIAL:-0}" != 0 ]; then
        for name in "${legs[@]}"; do
            leg "$name" || exit "$?"
        done
        exit 0
    fi
    work="$(mktemp -d)"
    declare -A pids=()
    began=$SECONDS
    # Each leg in its own process group, so stopping one reaches its test binaries, browsers
    # and docker client, not only the just that started them.
    set -m
    if [ -z "$gate_stop_fd" ]; then self_pgid="$(ps -o pgid= -p $$ | tr -d ' ')"; fi
    groups=()
    # Every process group under this script, nested ones included: test-go puts go test in a
    # group of its own, which a signal to the leg's group never reaches. A group outlives its
    # leader, so signalling groups also reaches processes already reparented out of this tree.
    collect() {
        local group
        while read -r group; do
            [[ " ${groups[*]} " == *" $group "* ]] || groups+=("$group")
        done < <(ps -A -o pid=,ppid=,pgid= | awk -v root="$$" -v self="$self_pgid" '
            { parent[$1] = $2; group[$1] = $3 }
            END {
                for (p in parent) {
                    q = p
                    while ((q in parent) && q != root && q > 1) q = parent[q]
                    if (q == root && p != root && group[p] != self) print group[p]
                }
            }')
    }
    signal() {
        local group
        for group in "${groups[@]}"; do kill "-$1" -- "-$group" 2>/dev/null || true; done
    }
    alive() {
        local group
        for group in "${groups[@]}"; do kill -0 -- "-$group" 2>/dev/null && return 0; done
        return 1
    }
    stop() {
        trap - EXIT
        trap '' TERM INT HUP
        if [ -n "$gate_stop_fd" ]; then
            # Linux: exit into the subreaper, which owns any remaining work.
            rm -rf "$work"
            return
        fi
        for name in "${!pids[@]}"; do groups+=("${pids[$name]}"); done
        # TERM first, so test-go's own trap and testdb.Main stop their containers; keep sweeping
        # for groups started meanwhile, for up to 90 s (longer than testdb's one-minute container
        # stop), then KILL whatever is left.
        for _ in $(seq 1 180); do
            collect
            signal TERM
            alive || break
            sleep 0.5
        done
        collect
        signal KILL
        wait 2>/dev/null || true
        rm -rf "$work"
    }
    trap stop EXIT
    trap 'exit 143' TERM INT HUP
    for name in "${legs[@]}"; do
        if [ "$name" = test-go ] || [ "$name" = test-go-fast ]; then
            ( rc=0; leg "$name" || rc=$?; echo "$rc" >"$work/$name.rc" ) &
        else
            ( rc=0; leg "$name" >"$work/$name.log" 2>&1 || rc=$?; echo "$rc" >"$work/$name.rc" ) &
        fi
        pids[$name]=$!
        echo "check: started $name"
    done
    declare -A reported=()
    while [ "${#reported[@]}" -lt "${#legs[@]}" ]; do
        sleep 5
        for name in "${legs[@]}"; do
            [ -z "${reported[$name]:-}" ] || continue
            if [ -s "$work/$name.rc" ]; then
                rc="$(cat "$work/$name.rc")"
            elif ! kill -0 "${pids[$name]}" 2>/dev/null && ! [ -s "$work/$name.rc" ]; then
                # The leg's shell is gone without recording a status: it was killed.
                rc=255
            else
                continue
            fi
            reported[$name]=1
            if [ -e "$work/$name.log" ]; then
                echo "===== $name output ====="
                cat "$work/$name.log"
            fi
            echo "check: $name finished with exit $rc after $((SECONDS - began))s"
            if [ "$rc" -ne 0 ]; then
                others=()
                for other in "${legs[@]}"; do [ -n "${reported[$other]:-}" ] || others+=("$other"); done
                echo "check: fail fast: $name failed; stopping ${others[*]:-nothing}" >&2
                exit 1
            fi
        done
    done

# Go can exit successfully even when a named test was skipped or did not run.
[positional-arguments]
[script('bash')]
_require-pass log +names:
    set -euo pipefail
    log="$1"
    shift
    for name in "$@"; do
        if ! awk -v prefix="--- PASS: $name " 'index($0, prefix) == 1 { passed = 1; exit } END { exit !passed }' "$log"; then
            echo "named test $name did not pass (renamed, skipped or filtered out)" >&2
            exit 1
        fi
    done

# fail fast on repository authority inventories before generation and database-heavy tests
[group('check')]
[script('bash')]
test-authority-inventory:
    set -euo pipefail
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    go test ./internal/authz ./internal/mdm/profiles/nativeownercallsites -race -count=1 -timeout=15m -p {{ gate_test_p }} -run '^(TestRoleNameAuthorityIsAllowlisted|TestCapabilitiesBuiltFromStringsAreClosed|TestDirectRoleCapabilityAuthorityUsesPrincipal|TestNativeOwnerCallSiteAllowlist)$' -v 2>&1 | tee "$log"
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps _require-pass "$log" TestRoleNameAuthorityIsAllowlisted TestCapabilitiesBuiltFromStringsAreClosed TestDirectRoleCapabilityAuthorityUsesPrincipal TestNativeOwnerCallSiteAllowlist

# Run the console journeys and draft dismissal checks on light-wide.
[group('check')]
test-console-smoke install_flags="": _web-deps
    GOFLAGS={{ quote(caller_goflags) }} just _browser-install {{ quote(install_flags) }}
    cd web && pnpm exec playwright test e2e/console-smoke.spec.ts e2e/console-truth.spec.mjs e2e/dialog-drafts.spec.ts --project=light-wide --max-failures=1

# the gate plus the Linux-only SBOM validator contract that CI adds
[group('check')]
ci: check sbom-contract

# NUL-separated Go sources the formatter validates: tracked and untracked-not-ignored (a new file
# counts before it is added), never an ignored file (machine-local codex/ evidence), skipping any deleted from the tree
go_inputs := "git ls-files -z --cached --others --exclude-standard -- '*.go' | while IFS= read -r -d '' f; do if [ -e \"$f\" ]; then printf '%s\\0' \"$f\"; fi; done"

# format Go, Python and SPA sources in place and reformat this justfile
[group('check')]
fmt: _web-deps _worker-deps fmt-python
    {{ go_inputs }} | xargs -0 -r gofmt -l -s -w --
    cd web && pnpm run format
    cd workers/email-inbound && pnpm run format
    just --fmt

# verify Go, Python, SPA, worker and justfile formatting; never rewrites
[group('check')]
fmt-check: fmt-check-web fmt-check-worker fmt-check-python

# The local formatter covers the Go and web CI jobs together.
fmt-check-web: _web-deps _fmt-check-go-and-just _fmt-check-spa

[no-exit-message]
_fmt-check-go-and-just:
    @have="$(just --version | awk '{print $2}')"; [ "$have" = "{{ just_version }}" ] || echo "warning: just $have on PATH, the justfile pins {{ just_version }}; formatter output may differ" >&2
    just --fmt --check
    unformatted="$({{ go_inputs }} | xargs -0 -r gofmt -l -s --)"; test -z "$unformatted" || { printf '%s\n' "$unformatted"; exit 1; }

# Both web legs need this exact check. Just runs it once when check-fast requests both legs.
[no-exit-message]
_fmt-check-spa: _web-deps
    cd web && pnpm run format:check

# verify email-inbound worker formatting; never rewrites
[no-exit-message]
fmt-check-worker: _worker-deps
    cd workers/email-inbound && pnpm run format:check

# run every linter: golangci-lint (includes govet), tagged go vet, SPA and worker lint, arbitre and Ruff
[group('check')]
lint: lint-go lint-web lint-worker lint-workflows lint-python

# In CI golangci-lint prints its stages (-v): package loading, analysis and peak memory.
# run golangci-lint (its standard set includes govet, run with the http2legacy tag) over every Go package, plus go vet for the tagged-only files
[group('check')]
[no-exit-message]
lint-go: _lint-go-vet _lint-go-analysis _lint-go-store-imports

_lint-go-vet:
    @echo "Running go vet on the server and enrolment packages."
    go vet -tags=http2legacy,brewmdm_ade_fixture ./cmd/brewmdmd ./internal/mdm/enrol

[script('bash')]
_lint-go-analysis:
    set -euo pipefail
    if command -v go >/dev/null 2>&1; then
        gopath="$(go env GOPATH)"
        [ -z "$gopath" ] || PATH="${gopath%%:*}/bin:$PATH"
    fi
    if ! command -v golangci-lint >/dev/null 2>&1; then
        echo "golangci-lint not found on PATH, the justfile pins {{ golangci_version }}: run 'just setup'" >&2
        exit 1
    fi
    raw="$(golangci-lint --version | awk '{print $4}')"
    have="v${raw#v}"
    if [ "$have" != "{{ golangci_version }}" ]; then
        if [ "${CI:-}" = "true" ]; then
            echo "golangci-lint $have on PATH, the justfile pins {{ golangci_version }}: run 'just setup'" >&2
            exit 1
        fi
        echo "warning: golangci-lint $have on PATH, the justfile pins {{ golangci_version }}; findings may differ from CI; run 'just setup' to match" >&2
    fi
    echo "Running golangci-lint on all Go packages. The first run can take several minutes."
    golangci-lint run{{ if env('CI', '') == 'true' { ' -v' } else { '' } }}

_lint-go-store-imports:
    go run ./tools/checkstoreimports

# run the SPA lint chain: prettier check, oxlint, design-system adherence
[group('check')]
[no-exit-message]
lint-web: _fmt-check-spa
    cd web && pnpm run lint:rules

# run the email-inbound worker lint chain: prettier check and oxlint
[group('check')]
[no-exit-message]
lint-worker: fmt-check-worker
    cd workers/email-inbound && pnpm run lint:rules

# check GitHub workflow policy with the pinned arbitre
[group('check')]
[no-exit-message]
[script('bash')]
lint-workflows:
    set -euo pipefail
    if command -v go >/dev/null 2>&1; then
        gopath="$(go env GOPATH)"
        [ -z "$gopath" ] || PATH="${gopath%%:*}/bin:$PATH"
    fi
    if ! command -v arbitre >/dev/null 2>&1; then
        echo "arbitre not found on PATH, the justfile pins {{ arbitre_version }}: run 'just setup'" >&2
        exit 1
    fi
    have="$(arbitre --version | sed -n '1{s/^v//;p}')"
    if [ "$have" != "{{ arbitre_version }}" ]; then
        if [ "${CI:-}" = "true" ]; then
            echo "arbitre $have on PATH, the justfile pins {{ arbitre_version }}: run 'just setup'" >&2
            exit 1
        fi
        echo "warning: arbitre $have on PATH, the justfile pins {{ arbitre_version }}; findings may differ from CI; run 'just setup' to match" >&2
    fi
    arbitre --profile correctness --color=always

# type-check Python, the SPA and the email-inbound worker
[group('check')]
typecheck: typecheck-web typecheck-worker typecheck-python

# type-check the SPA project references
[group('check')]
[no-exit-message]
typecheck-web: _web-deps
    cd web && pnpm exec tsc -b
    cd web && pnpm exec tsc -p tsconfig.tests.json

# type-check the email-inbound worker and validate its deploy bundle
[group('check')]
[no-exit-message]
typecheck-worker: _worker-deps
    cd workers/email-inbound && pnpm run check
    cd workers/email-inbound && pnpm exec wrangler deploy --dry-run

# Locked Python checks and offline Apple drift fixtures. The Go race suite tests gate shutdown.
[group('check')]
check-python: fmt-check-python lint-python typecheck-python test-python

fmt-python:
    uv run --locked --managed-python ruff format .

fmt-check-python:
    uv run --locked --managed-python ruff format --check .

lint-python:
    uv run --locked --managed-python ruff check .

typecheck-python:
    uv run --locked --managed-python ty check

# Exercise drift discovery and review with local Git and fake issue endpoints.
[group('check')]
test-python: test-profilemanifests
    python3 -B -m unittest discover -s internal/gaterecipe -v
    uv run --locked --managed-python python -B -m unittest discover -s .github/apple-schema-drift -v

[group('check')]
test-profilemanifests:
    python3 -B -m unittest discover -s tools/profilemanifests -v

# type-check, test and simulate every Quint formal specification under spec/
[group('check')]
[no-exit-message]
[script('bash')]
spec-check: _spec-deps
    set -euo pipefail
    shopt -s nullglob
    specs=(spec/*.qnt)
    [ "${#specs[@]}" -gt 0 ] || { echo "spec-check: no .qnt files under spec/" >&2; exit 1; }
    cd spec
    for path in "${specs[@]}"; do
        file="${path#spec/}"
        echo "=== spec-check: $file ==="
        if grep -Eq '^[[:space:]]*run[[:space:]]+[A-Za-z0-9_]+Test\b' "$file"; then
            pnpm exec quint test --backend=typescript --seed=0x20261208 "$file"
        fi
        pnpm exec quint run --backend=typescript --verbosity=1 --seed=0x20261208 --max-samples=500 --max-steps=25 "$file"
    done

# run every test suite: Go race (including gate shutdown), SPA unit, worker, Python fixtures
[group('check')]
test: test-web test-worker test-python test-go

# run the Go race suite against disposable PostgreSQL; needs Docker
[group('check')]
[no-exit-message]
test-go filter="" shard="":
    #!/usr/bin/env bash
    set -euo pipefail
    filter={{ quote(filter) }}
    shard={{ quote(shard) }}
    if [ -n "$filter" ]; then
        exec go test ./... -race -timeout=15m -p {{ gate_test_p }} -run "$filter"
    fi
    gate_stop_fd=
    if [ '{{ os() }}' = linux ]; then
        # The helper beside this justfile, else the working tree's own copy.
        gate_stop_helper={{ quote(justfile_directory() / "internal" / "gaterecipe" / "gate-stop.py") }}
        [ -f "$gate_stop_helper" ] || gate_stop_helper=internal/gaterecipe/gate-stop.py
        [ -n "${BREWMDM_GATE_STOP_FD:-}" ] || exec python3 "$gate_stop_helper" "$0"
        gate_stop_fd="$BREWMDM_GATE_STOP_FD"
        unset BREWMDM_GATE_STOP_FD
    fi
    # Discovery is authoritative: declared units select members of this inventory,
    # never extra invocations. A nonempty inventory need not contain any main packages.
    listed_packages="$(go list ./...)"
    [ -n "$listed_packages" ] || { echo "test-go: no packages discovered" >&2; exit 1; }
    # Scoped recipes narrow the run to their selection; every phase below then applies unchanged.
    if [ -n "${GATE_GO_PACKAGES_FILE:-}" ]; then
        listed_packages="$(printf '%s\n' "$listed_packages" | grep -Fx -f "$GATE_GO_PACKAGES_FILE" || true)"
        [ -n "$listed_packages" ] || { echo "test-go: none of the selected packages exist" >&2; exit 1; }
        # Not for the tests: internal/gaterecipe runs this recipe itself and would inherit the selection.
        unset GATE_GO_PACKAGES_FILE
    fi
    read -r -a declared_whole <<<{{ quote(whole_go_packages) }}
    packages="$(printf '%s\n' "$listed_packages" | grep -Fvx -e "{{ checkin_package }}" -f <(printf '%s\n' "${declared_whole[@]}") || true)"
    whole_packages=()
    whole_pids=()
    whole_codes=()
    for package in "${declared_whole[@]}"; do
        if grep -Fxq "$package" <<<"$listed_packages"; then whole_packages+=("$package"); fi
    done
    logs="$(mktemp -d)"
    names=()
    pids=()
    codes=()
    main_pid=0
    main_done=
    main_lines=0
    # Each background job gets its own process group, so finish can stop a run's test binary
    # (and the PostgreSQL container it holds) and not only the go command that started it.
    set -m
    # Runs on every exit, a cancelled run included: stop whatever is still running, then keep
    # the shard logs in the output. Later signals are ignored so they cannot skip the dump.
    finish() {
        local exit_status=$?
        trap - EXIT
        trap '' TERM INT HUP
        if [ -n "$gate_stop_fd" ]; then
            # Hold the shell and logs while the subreaper stops the workers. Known limit: a
            # worker that outlives the 90 s ceiling gets this shell KILLed with it, which
            # keeps the requested status but loses the log dump below and the removal of
            # $logs. Dumping after the ceiling would extend it.
            if printf '%d\n' "$exit_status" >&"$gate_stop_fd" && read -r -u "$gate_stop_fd" stopped && [ "$stopped" = D ]; then
                if [ -f "$logs/main.out" ]; then tail -n +"$((main_lines + 1))" "$logs/main.out"; fi
            else
                echo "test-go: lost the Linux gate stop supervisor" >&2
            fi
        else
            stop_legacy
        fi
        for i in "${!whole_packages[@]}"; do
            if [ "$i" -lt "${#whole_pids[@]}" ]; then
                echo "=== whole ${whole_packages[$i]} (exit ${whole_codes[$i]:-cancelled}) ==="
                cat "$logs/whole-$i.log"
            else
                echo "=== whole ${whole_packages[$i]} (not started) ==="
            fi
        done
        for i in "${!names[@]}"; do
            if [ "$i" -lt "${#pids[@]}" ]; then
                echo "=== checkin ${names[$i]} (exit ${codes[$i]:-cancelled}) ==="
                cat "$logs/${names[$i]}.log"
            else
                echo "=== checkin ${names[$i]} (not started) ==="
            fi
        done
        rm -rf "$logs"
    }
    stop_legacy() {
        for i in "${!pids[@]}"; do
            if [ "${pids[$i]}" -gt 0 ] && [ -z "${codes[$i]:-}" ]; then kill -- "-${pids[$i]}" 2>/dev/null || true; fi
        done
        if [ "$main_pid" -gt 0 ] && [ -z "$main_done" ]; then kill -- "-$main_pid" 2>/dev/null || true; fi
        for i in "${!whole_pids[@]}"; do
            if [ -z "${whole_codes[$i]:-}" ]; then kill -- "-${whole_pids[$i]}" 2>/dev/null || true; fi
        done
        # Wait for each job's leader to be gone before the KILL sweep, so its own cleanup (a test
        # binary stopping its PostgreSQL container) can finish. A bare `wait` is not enough: a
        # repeated signal that was already pending when this started makes it return at once
        # (status 143) with every job still running. kill -0 says whether the leader is gone, and a
        # `wait` that returned early is simply repeated.
        for pid in "$main_pid" "${whole_pids[@]}" "${pids[@]}"; do
            while [ "$pid" -gt 0 ] && kill -0 "$pid" 2>/dev/null; do wait "$pid" 2>/dev/null || true; done
        done
        wait 2>/dev/null || true
        # Catch anything forked into a group while its TERM was in flight.
        for i in "${!pids[@]}"; do kill -KILL -- "-${pids[$i]}" 2>/dev/null || true; done
        if [ "$main_pid" -gt 0 ]; then kill -KILL -- "-$main_pid" 2>/dev/null || true; fi
        for i in "${!whole_pids[@]}"; do kill -KILL -- "-${whole_pids[$i]}" 2>/dev/null || true; done
    }
    trap finish EXIT
    # A second signal must not interrupt the first one's cleanup: it would run this handler
    # again from inside finish and exit before finish had stopped anything. So the handler's
    # first act is to ignore further signals. (A canceller commonly sends two, and a
    # terminal's interrupt reaches both just and this shell.)
    interrupted() { trap '' TERM INT HUP; exit 143; }
    trap interrupted TERM INT HUP
    # A signal that lands between forking a job and recording its pid would make finish skip
    # that job: it would run on, with its container, after the run was cancelled. So hold the
    # signal (note it, do not act) from the fork to the record, then act on it at once.
    held=
    hold() { held=; trap 'held=1' TERM INT HUP; }
    release() { trap interrupted TERM INT HUP; [ -z "$held" ] || interrupted; }
    patterns=()
    if grep -Fxq "{{ checkin_package }}" <<<"$listed_packages"; then
        for list in {{ checkin_shard_dir }}/*.txt; do
            [ -e "$list" ] || { echo "no shard list under {{ checkin_shard_dir }}" >&2; exit 1; }
            names+=("$(basename "$list" .txt)")
            # Strip leading and trailing whitespace (CR included) from each line before joining.
            patterns+=("^($(sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$list" | grep -v -e '^#' -e '^$' | paste -sd'|' -))\$")
        done
    fi
    # A shard (INDEX/COUNT, from `just test-go-shard`) keeps its share of main packages,
    # declared whole units and checkin lists. Every unit goes to exactly one shard: heaviest
    # first, each to the least-loaded shard, by the seconds in go_package_seconds (30 if absent), so a
    # stale or missing weight only unbalances the shards and never drops a package. A serial unit
    # weighs go_shard_serial_factor times its seconds. Each split package is one unit
    # per part (_test-go-parts), each dealt to as many different shards as there are; unsharded, all
    # run, one after another.
    schema_parts=({{ schema_parts }})
    brewmdmd_parts=({{ brewmdmd_parts }})
    httpapi_parts=({{ httpapi_parts }})
    if [ -n "$shard" ]; then
        if ! [[ $shard =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
            echo "test-go: shard must be INDEX/COUNT with 1 <= INDEX <= COUNT, not '$shard'" >&2
            exit 2
        fi
        mine="$({
            if [ -n "$packages" ]; then printf '%s\n' $packages; fi
            for package in "${whole_packages[@]}"; do
                if [ "$package" = {{ quote(schema_package) }} ]; then
                    for part in "${schema_parts[@]}"; do printf 'schema:%s\n' "$part"; done
                elif [ "$package" = {{ quote(brewmdmd_package) }} ]; then
                    for part in "${brewmdmd_parts[@]}"; do printf 'brewmdmd:%s\n' "$part"; done
                elif [ "$package" = {{ quote(httpapi_package) }} ]; then
                    for part in "${httpapi_parts[@]}"; do printf 'httpapi:%s\n' "$part"; done
                else
                    printf '%s\n' "$package"
                fi
            done
            for name in "${names[@]}"; do printf 'checkin:%s\n' "$name"; done
        } | awk -v file={{ quote(go_package_seconds) }} -v idx="${BASH_REMATCH[1]}" -v n="${BASH_REMATCH[2]}" \
            -v serial={{ quote(go_shard_serial_factor) }} -v whole={{ quote(whole_go_packages) }} '
            BEGIN {
                while ((getline line < file) > 0) { if (line ~ /^#/ || line == "") continue; split(line, f, "\t"); w[f[2]] = f[1] + 0 }
                nw = split(whole, list, " "); for (i = 1; i <= nw; i++) declared[list[i]] = 1
            }
            { c++; item[c] = $0; wt[c] = (($0 in w) ? w[$0] : 30) * (($0 in declared || $0 ~ /^(checkin|schema|brewmdmd|httpapi):/) ? serial : 1); ord[c] = c }
            END {
                for (i = 2; i <= c; i++) {
                    k = ord[i]; j = i - 1
                    while (j >= 1 && (wt[ord[j]] < wt[k] || (wt[ord[j]] == wt[k] && item[ord[j]] > item[k]))) { ord[j + 1] = ord[j]; j-- }
                    ord[j + 1] = k
                }
                for (i = 1; i <= c; i++) {
                    k = ord[i]; best = 1
                    grp = item[k] ~ /^(schema|brewmdmd|httpapi):/ ? substr(item[k], 1, index(item[k], ":") - 1) : ""
                    # Spread the database walks without changing their main-package weights.
                    if (item[k] ~ /\/internal\/schema\/fingerprinttest\/shards\/shard[0-9]+$/) grp = "fingerprint"
                    for (b = 2; b <= n; b++) {
                        if (grp != "" && held[grp, b] + 0 != held[grp, best] + 0) { if (held[grp, b] + 0 < held[grp, best] + 0) best = b }
                        else if (load[b] + 0 < load[best] + 0) best = b
                    }
                    load[best] += wt[k]; if (grp != "") held[grp, best]++
                    if (best == idx) print item[k]
                }
            }')"
        packages="$(printf '%s\n' $packages | grep -Fx -f <(printf '%s\n' "$mine") || true)"
        kept_whole=()
        kept_schema_parts=()
        kept_brewmdmd_parts=()
        kept_httpapi_parts=()
        for package in "${whole_packages[@]}"; do
            if [ "$package" = {{ quote(schema_package) }} ]; then
                for part in "${schema_parts[@]}"; do
                    if grep -Fxq "schema:$part" <<<"$mine"; then kept_schema_parts+=("$part"); fi
                done
                if [ "${#kept_schema_parts[@]}" -gt 0 ]; then kept_whole+=("$package"); fi
            elif [ "$package" = {{ quote(brewmdmd_package) }} ]; then
                for part in "${brewmdmd_parts[@]}"; do
                    if grep -Fxq "brewmdmd:$part" <<<"$mine"; then kept_brewmdmd_parts+=("$part"); fi
                done
                if [ "${#kept_brewmdmd_parts[@]}" -gt 0 ]; then kept_whole+=("$package"); fi
            elif [ "$package" = {{ quote(httpapi_package) }} ]; then
                for part in "${httpapi_parts[@]}"; do
                    if grep -Fxq "httpapi:$part" <<<"$mine"; then kept_httpapi_parts+=("$part"); fi
                done
                if [ "${#kept_httpapi_parts[@]}" -gt 0 ]; then kept_whole+=("$package"); fi
            elif grep -Fxq "$package" <<<"$mine"; then
                kept_whole+=("$package")
            fi
        done
        whole_packages=("${kept_whole[@]}")
        schema_parts=("${kept_schema_parts[@]}")
        brewmdmd_parts=("${kept_brewmdmd_parts[@]}")
        httpapi_parts=("${kept_httpapi_parts[@]}")
        kept_names=()
        kept_patterns=()
        for i in "${!names[@]}"; do
            if grep -Fxq "checkin:${names[$i]}" <<<"$mine"; then
                kept_names+=("${names[$i]}")
                kept_patterns+=("${patterns[$i]}")
            fi
        done
        names=("${kept_names[@]}")
        patterns=("${kept_patterns[@]}")
        echo "test-go: shard $shard runs $(printf '%s\n' $packages | grep -c . || true) main packages, whole packages: ${whole_packages[*]:-none}, checkin lists: ${names[*]:-none}, schema parts: ${schema_parts[*]:-none}, brewmdmd parts: ${brewmdmd_parts[*]:-none}, httpapi parts: ${httpapi_parts[*]:-none}"
    fi
    # The main run goes first and alone, in the background so a signal reaches the trap at once
    # and not after the run ends. Whole packages run one at a time after it, then checkin;
    # their race binaries and databases never add to the -p run's or each other's.
    # Fail fast (GATE_FAIL_FAST, default 1): the first `FAIL<tab>package` line stops every other
    # package and skips whole packages and checkin. A host fault (a PostgreSQL container that never
    # starts, a vanished build-cache entry) otherwise fails each of 160 packages in turn, about an hour,
    # before the run reports anything. GATE_FAIL_FAST=0 runs every package and every shard.
    fail_fast={{ quote(env('GATE_FAIL_FAST', '1')) }}
    status=0
    failed=
    stream_main() {
        while IFS= read -r line; do
            printf '%s\n' "$line"
            main_lines=$((main_lines + 1))
            if [ "$fail_fast" != 0 ] && [ -z "$failed" ] && [[ $line =~ ^FAIL[[:space:]]+([^[:space:]]+) ]]; then
                failed="${BASH_REMATCH[1]}"
                echo "test-go: fail fast: $failed failed, stopping the remaining packages and skipping whole packages and the checkin shards (GATE_FAIL_FAST=0 runs them all)" >&2
                if [ -n "$gate_stop_fd" ]; then exit 1; fi
                kill -- "-$main_pid" 2>/dev/null || true
                # Stop reading: a process forked while that TERM was in flight keeps the fifo open,
                # and the sweep below, not its end of file, is what stops it.
                break
            fi
        done
    }
    # Serial-only and empty shards have no main producer to stream or wait for.
    if [ -n "$packages" ]; then
        if [ -n "$gate_stop_fd" ]; then
            # The Linux producer writes to a file, not to the stream's reader. A
            # failure or cancellation can stop reading without breaking its output
            # during INT cleanup or waiting for EOF from a surviving descendant.
            : >"$logs/main.out"
        else
            mkfifo "$logs/main.out"
        fi
        hold
        retry=()
        if [ "${BREWMDM_GO_QUARANTINE:-}" = 1 ] && grep -q '/internal/mirrormaterializer$' <<<"$packages"; then
            retry=("-exec=python3 {{ justfile_directory() }}/internal/gaterecipe/quarantine.py")
        fi
        unset BREWMDM_GO_QUARANTINE
        # shellcheck disable=SC2086
        go test $packages "${retry[@]}" -race -timeout={{ go_test_timeout }} -p {{ gate_test_p }} >"$logs/main.out" 2>&1 &
        main_pid=$!
        release
        if [ -n "$gate_stop_fd" ]; then
            stream_main < <(tail -n +1 -s 0.1 --pid="$main_pid" -f "$logs/main.out")
        else
            stream_main <"$logs/main.out"
        fi
        wait "$main_pid" || status=$?
        main_done=1
        # A process forked while the TERM was in flight (a test binary go was starting) is in the
        # group but missed it; sweep the group so nothing outlives the run with its container.
        if [ -n "$failed" ]; then kill -KILL -- "-$main_pid" 2>/dev/null || true; fi
        if [ "$fail_fast" != 0 ] && { [ -n "$failed" ] || [ "$status" -ne 0 ]; }; then
            exit 1
        fi
    fi
    for i in "${!whole_packages[@]}"; do
        hold
        if [ "${whole_packages[$i]}" = {{ quote(schema_package) }} ]; then
            GOFLAGS={{ quote(caller_goflags) }} just --justfile {{ quote(justfile()) }} --working-directory "$PWD" --no-deps _test-go-parts {{ quote(schema_package) }} {{ quote(schema_test_sources) }} {{ quote(schema_parts) }} {{ quote(go_test_timeout) }} "${schema_parts[*]}" >"$logs/whole-$i.log" 2>&1 &
        elif [ "${whole_packages[$i]}" = {{ quote(brewmdmd_package) }} ]; then
            GOFLAGS={{ quote(caller_goflags) }} just --justfile {{ quote(justfile()) }} --working-directory "$PWD" --no-deps _test-go-parts {{ quote(brewmdmd_package) }} {{ quote(brewmdmd_test_sources) }} {{ quote(brewmdmd_parts) }} {{ quote(go_test_timeout) }} "${brewmdmd_parts[*]}" >"$logs/whole-$i.log" 2>&1 &
        elif [ "${whole_packages[$i]}" = {{ quote(httpapi_package) }} ]; then
            GOFLAGS={{ quote(caller_goflags) }} just --justfile {{ quote(justfile()) }} --working-directory "$PWD" --no-deps _test-go-parts {{ quote(httpapi_package) }} internal/httpapi {{ quote(httpapi_parts) }} {{ quote(go_test_timeout) }} "${httpapi_parts[*]}" >"$logs/whole-$i.log" 2>&1 &
        else
            go test "${whole_packages[$i]}" -race -timeout={{ go_test_timeout }} >"$logs/whole-$i.log" 2>&1 &
        fi
        whole_pids+=("$!")
        release
        # The code stays unset until wait finishes, so cancellation stops the group.
        code=0
        wait "${whole_pids[$i]}" || code=$?
        whole_codes[i]=$code
        if [ "$code" -ne 0 ]; then
            status=1
            if [ "$fail_fast" != 0 ]; then
                echo "test-go: fail fast: ${whole_packages[$i]} failed, skipping later whole packages and checkin shards (GATE_FAIL_FAST=0 runs them all)" >&2
                exit 1
            fi
        fi
    done
    for i in "${!names[@]}"; do
        hold
        go test ./internal/mdm/checkin -race -timeout={{ go_test_timeout }} -run "${patterns[$i]}" >"$logs/${names[$i]}.log" 2>&1 &
        pids+=("$!")
        release
    done
    for i in "${!pids[@]}"; do
        code=0
        wait "${pids[$i]}" || code=$?
        codes[i]=$code
        if [ "$code" -ne 0 ]; then status=1; fi
    done
    exit "$status"

# run shard INDEX of COUNT of the Go race suite; the COUNT shards together run exactly `just test-go`
[group('check')]
[no-exit-message]
test-go-shard index count:
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps test-go "" {{ quote(index + "/" + count) }}

# everything `check` runs except its Go tests: with `test-go-fast` beside it, the split fast gate
[group('check')]
check-without-go: fmt-check test-authority-inventory gen-check notices-check lint typecheck build bundle-check test-console-smoke test-web test-worker test-python spec-check
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps _check-heavy 'image'

# everything `check-full` runs except the Go race suite: with `test-go-shard` 1..N beside it, a split full gate
[group('check')]
check-full-without-go: check-without-go

# Prints "mode targeted" with one "package <path>" line each
# (changed packages, direct importers of packages with non-test changes, and the repository readers
# when a path outside the Go tree changed), "mode split" with the same lines when that selection
# weighs more than go_fast_split_seconds (CI runs it across the race shards; past go_fast_wide_seconds
# it adds a "main-push deferred" line, and a main push leaves it to the nightly), or "mode full" with
# its reasons. Packages where only *_test.go files changed do not expand their direct importers.
# A go.mod or go.sum change selects the packages whose test binaries reach a module whose require,
# replace or go.sum lines changed; any other go.mod change (the go version, the toolchain, an
# exclude) is full. A path under db/schema or db/migrations adds the
# packages in race_schema_set, the migration proofs and schema guards, instead of its own package's
# direct importers, and leaves the whole suite to the nightly. Full, so every shard runs, when the
# change set cannot be known, when go.work or sqlc.yaml changed (every package can see those; a query
# change alone reaches its regenerated store packages, which the diff holds), when a race_schema_set
# entry names no package, or when a changed file under the Go tree is in no package.
# The change set is GO_FAST_BASE..HEAD when that is set (CI), otherwise everything since the merge
# base with origin/main.
# print how much of the Go race suite this change needs
[group('check')]
[no-exit-message]
test-go-scope:
    #!/usr/bin/env bash
    set -euo pipefail
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    full() { echo "mode full"; printf 'reason %s\n' "$@"; exit 0; }
    top="$(git rev-parse --show-toplevel 2>/dev/null)" || full "this is not a git checkout"
    cd "$top"
    list="$scratch/files"
    # The revision go.mod and go.sum are compared against.
    modbase=
    if [ -n "${GO_FAST_BASE+x}" ]; then
        git rev-parse --verify --quiet "${GO_FAST_BASE}^{commit}" >/dev/null || full "the change base ${GO_FAST_BASE} is not a commit in this checkout"
        git diff -z --name-only --no-renames "$GO_FAST_BASE" HEAD -- >"$list" || full "the change since ${GO_FAST_BASE} could not be listed"
        modbase="$GO_FAST_BASE"
    else
        base="$(git merge-base origin/main HEAD 2>/dev/null)" || full "no merge base with origin/main"
        { git diff -z --name-only --no-renames "$base" -- && git ls-files -z --others --exclude-standard; } >"$list" || full "the change since the merge base could not be listed"
        modbase="$base"
    fi
    files=()
    while IFS= read -r -d '' f; do
        case "$f" in .private-dependencies/*) ;; *) files+=("$f") ;; esac
    done < <(sort -zu "$list")
    wide=()
    modules=0
    schema=0
    for f in ${files[@]+"${files[@]}"}; do
        case "$f" in
            go.mod | go.sum) modules=1 ;;
            go.work | go.work.sum | sqlc.yaml) wide+=("$f changes the dependencies or schema every package sees") ;;
            db/schema/* | db/migrations/*) schema=$((schema + 1)) ;;
        esac
    done
    [ "${#wide[@]}" -eq 0 ] || full "${wide[@]}"
    # A go.mod or go.sum change: the modules whose require, replace or go.sum lines differ. Any other
    # go.mod directive reaches every package, and so does a change with nothing to compare it with.
    : >"$scratch/modules"
    if [ "$modules" = 1 ]; then
        [ -n "$modbase" ] || full "go.mod or go.sum changed and there is no base to compare them with"
        modlines() {
            go mod edit -print "$1" | awk '
                { sub(/[[:space:]]*\/\/.*$/, "") }
                /^[[:space:]]*$/ { next }
                block == "" && /^[a-z]+[[:space:]]*\($/ { block = $1; sub(/\($/, "", block); next }
                block != "" && /^[[:space:]]*\)/ { block = ""; next }
                { verb = block; line = $0; if (block == "") { verb = $1; sub(/^[^[:space:]]+[[:space:]]+/, "", line) }
                  gsub(/^[[:space:]]+|[[:space:]]+$/, "", line); split(line, a, /[[:space:]]+/) }
                verb == "require" { print "R " a[1] " " a[2]; next }
                verb == "replace" { print "P " a[1] " " line; next }
                { print "O " verb " " line }'
        }
        git show "$modbase:go.mod" >"$scratch/old.mod" 2>/dev/null || full "go.mod is new since $modbase"
        [ -f go.mod ] || full "go.mod is gone"
        git show "$modbase:go.sum" >"$scratch/old.sum" 2>/dev/null || : >"$scratch/old.sum"
        cat go.sum >"$scratch/new.sum" 2>/dev/null || : >"$scratch/new.sum"
        modlines "$scratch/old.mod" | sort -u >"$scratch/old.lines" || full "go.mod at $modbase could not be read"
        modlines go.mod | sort -u >"$scratch/new.lines" || full "go.mod could not be read"
        if ! cmp -s <(grep '^O ' "$scratch/old.lines" || true) <(grep '^O ' "$scratch/new.lines" || true); then
            full "go.mod changes a directive other than require or replace, which every package sees"
        fi
        { comm -3 "$scratch/old.lines" "$scratch/new.lines" | awk '{ print $2 }'
          comm -3 <(sort -u "$scratch/old.sum") <(sort -u "$scratch/new.sum") | awk 'NF { print $1 }'
        } | sort -u >"$scratch/modules"
    fi
    go list -f '{{ "{{" }}.ImportPath}}|{{ "{{" }}.Module.Path}}|{{ "{{" }}join .Imports " "}} {{ "{{" }}join .TestImports " "}} {{ "{{" }}join .XTestImports " "}}' ./... >"$scratch/graph" 2>"$scratch/graph.err" \
        || full "the Go package graph could not be listed: $(head -n 1 "$scratch/graph.err")"
    declare -A pkgdir=()
    while IFS='|' read -r pkg module _; do
        rel="${pkg#"$module"}"; rel="${rel#/}"
        pkgdir["${rel:-.}"]="$pkg"
    done <"$scratch/graph"
    : >"$scratch/prod_seeds"
    : >"$scratch/test_only_seeds"
    readers=0
    for f in ${files[@]+"${files[@]}"}; do
        # The schema set below stands in for the schema and migration packages' direct importers.
        case "$f" in db/schema/* | db/migrations/*) continue ;; esac
        orig_dir="$(dirname -- "$f")"
        dir="$orig_dir"
        found=0
        while :; do
            if [ -n "${pkgdir[$dir]+x}" ]; then
                if [ "$orig_dir" = "$dir" ] && [[ "${f##*/}" == *_test.go ]]; then
                    printf '%s\n' "${pkgdir[$dir]}" >>"$scratch/test_only_seeds"
                else
                    printf '%s\n' "${pkgdir[$dir]}" >>"$scratch/prod_seeds"
                fi
                found=1
                break
            fi
            [ "$dir" = . ] && break
            dir="$(dirname -- "$dir")"
        done
        [ "$found" = 0 ] || continue
        case "$f" in
            *.go | internal/* | cmd/* | tools/* | api/*) full "$f is under the Go tree in no package, so nothing says what it affects" ;;
        esac
        readers=1
    done
    # Production-changed packages and the packages that import one directly, from sources or tests;
    # packages with only *_test.go changes are selected directly without expanding their importers.
    awk -F'|' '
        FILENAME == ARGV[1] { prod[$0] = 1; next }
        FILENAME == ARGV[2] { test_only[$0] = 1; next }
        { n = split($3, imports, " "); for (i = 1; i <= n; i++) if (imports[i] in prod) hit[$1] = 1 }
        END { for (p in prod) print p; for (p in test_only) print p; for (p in hit) print p }' \
        "$scratch/prod_seeds" "$scratch/test_only_seeds" "$scratch/graph" >"$scratch/selected"
    if [ "$readers" = 1 ]; then
        while IFS= read -r reader; do
            case "$reader" in '' | '#'*) continue ;; esac
            awk -F'|' -v p="$reader" '$1 == p { found = 1 } END { exit !found }' "$scratch/graph" \
                || full "$reader is listed in {{ race_repo_readers }} but is not a package of this module"
            printf '%s\n' "$reader" >>"$scratch/selected"
        done <{{ quote(race_repo_readers) }}
    fi
    # A schema change: the fixed schema set. An entry ending in /... also takes every package below it.
    if [ "$schema" -gt 0 ]; then
        while IFS= read -r entry; do
            case "$entry" in '' | '#'*) continue ;; esac
            matched="$(awk -F'|' -v p="$entry" 'BEGIN { tree = sub(/\/\.\.\.$/, "", p) }
                $1 == p || (tree && index($1, p "/") == 1) { print $1 }' "$scratch/graph")"
            [ -n "$matched" ] || full "$entry is listed in {{ race_schema_set }} but names no package of this module"
            printf '%s\n' "$matched" >>"$scratch/selected"
        done <{{ quote(race_schema_set) }}
    fi
    # Every package whose test binary reaches a changed module, directly or not.
    if [ -s "$scratch/modules" ]; then
        go list -test -f '{{ "{{" }}.ImportPath}}|{{ "{{" }}join .Deps " "}}' ./... >"$scratch/testdeps" 2>"$scratch/testdeps.err" \
            || full "the Go test dependency graph could not be listed: $(head -n 1 "$scratch/testdeps.err")"
        awk -F'|' 'FILENAME == ARGV[1] { if ($0 != "") mod[$0] = 1; next }
            $1 ~ /\.test$/ {
                n = split($2, deps, " ")
                for (i = 1; i <= n; i++) {
                    x = deps[i]; sub(/ .*$/, "", x)
                    while (x != "") {
                        if (x in mod) { print substr($1, 1, length($1) - 5); next }
                        if (index(x, "/") == 0) break
                        sub(/\/[^\/]*$/, "", x)
                    }
                }
            }' "$scratch/modules" "$scratch/testdeps" >>"$scratch/selected"
    fi
    sort -u -o "$scratch/selected" "$scratch/selected"
    weight="$(awk -F'\t' -v checkin={{ quote(checkin_package) }} 'FILENAME == ARGV[1] {
            if ($0 !~ /^#/ && NF >= 2) { w[$2] = $1; if ($2 ~ /^checkin:/) c += $1 }
            next
        }
        { s += ($0 == checkin) ? c : (($0 in w) ? w[$0] : 30) }
        END { printf "%g", s + 0 }' {{ quote(go_package_seconds) }} "$scratch/selected")"
    if awk -v w="$weight" -v l={{ go_fast_split_seconds }} 'BEGIN { exit !(w > l) }'; then
        echo "mode split"
        echo "reason the selected packages weigh $weight s, over {{ go_fast_split_seconds }} s for one job"
        if awk -v w="$weight" -v l={{ go_fast_wide_seconds }} 'BEGIN { exit !(w > l) }'; then
            echo "main-push deferred"
            echo "reason over {{ go_fast_wide_seconds }} s, a main push leaves the selection to the nightly"
        fi
    else
        echo "mode targeted"
    fi
    if [ -s "$scratch/modules" ]; then
        echo "reason go.mod or go.sum changes module(s) $(paste -sd' ' "$scratch/modules")"
    fi
    if [ "$schema" -gt 0 ]; then
        echo "reason $schema db/schema or db/migrations path(s) changed: added the schema set in {{ race_schema_set }}; the whole Go race suite is deferred to the nightly"
    fi
    echo "reason ${#files[@]} changed path(s) select $(grep -c . "$scratch/selected" || true) package(s), weight $weight s"
    sed 's/^/package /' "$scratch/selected"

# The guard tests in go_guard_tests, whatever the change, then the race tests test-go-scope selects
# (targeted or split: a gate runs a split selection in one job), in test-go's phases. Mode full, or a
# scope it cannot compute, runs the whole suite.
# run the fast set's Go tests
[group('check')]
[no-exit-message]
test-go-fast:
    #!/usr/bin/env bash
    set -uo pipefail
    top="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
    self=(just --justfile {{ quote(justfile()) }} --working-directory "$top" --no-deps)
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    if ! GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go-scope >"$work/plan"; then
        echo "test-go-fast: the scope could not be computed" >&2
        : >"$work/plan"
    fi
    sed 's/^/test-go-fast: /' "$work/plan"
    if ! grep -Eqx 'mode (targeted|split)' "$work/plan"; then
        echo "test-go-fast: running the whole Go race suite"
        GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go
        exit $?
    fi
    GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go-guards || exit $?
    sed -n 's/^package //p' "$work/plan" >"$work/selected"
    if [ -s "$work/selected" ]; then
        GATE_GO_PACKAGES_FILE="$work/selected" GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go || exit $?
    else
        echo "test-go-fast: no package selected beyond the guards"
    fi

# The guard tests in go_guard_tests, each of which must pass by name. test-go-fast runs them first;
# CI runs them alone when the selection is split across the race shards or deferred to the nightly.
# run the Go guard tests
[group('check')]
[no-exit-message]
test-go-guards list=go_guard_tests shard="" plan="":
    #!/usr/bin/env bash
    set -uo pipefail
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    shard={{ quote(shard) }}
    case "$shard" in ''|server|api|schema|source|source-mdm) ;; *) echo "test-go-guards: unknown shard $shard" >&2; exit 1 ;; esac
    while read -r dir name mode extra; do
        case "$dir" in '' | '#'*) continue ;; esac
        # The separate documentation list has two columns and always uses -race.
        if [ {{ quote(list) }} = {{ quote(docs_tests) }} ]; then
            extra="$mode$extra"
            mode=race
        fi
        if [[ ! $name =~ ^Test[A-Za-z0-9_]+$ || ! $mode =~ ^(source|race)$ || -n $extra ]]; then
            echo "test-go-guards: bad line in {{ list }}: $dir $name $mode $extra" >&2
            exit 1
        fi
        # Each compiled-suite check shares its target's race build cache. Split
        # the static scans across two runners with the plain compiler cache.
        case "$mode:$dir:$name" in
            source:internal/mdm*|source:internal/httpapi*) part=source-mdm ;;
            source:*) part=source ;;
            race:internal/gaterecipe:TestHTTPAPIShardPartitionsTheCompiledSuite) part=api ;;
            race:internal/gaterecipe:TestSchemaShardPartitionsTheCompiledSuite) part=schema ;;
            race:internal/httpapi:*|race:internal/apitoken:*|race:internal/authz:*) part=api ;;
            race:internal/schema:*|race:tools/migrationcheck:*|race:internal/mdm*) part=schema ;;
            *) part=server ;;
        esac
        if [ -n "$shard" ] && [ "$shard" != "$part" ]; then continue; fi
        printf '%s %s %s\n' "$dir" "$name" "$mode" >>"$work/selected" || exit 1
    done <{{ quote(list) }}
    [ -s "$work/selected" ] || { echo "test-go-guards: {{ list }} lists no guard" >&2; exit 1; }
    if [ {{ quote(plan) }} = --list ]; then cat "$work/selected"; exit 0; fi
    for group in race source; do
        names=()
        packages=()
        while read -r dir name mode; do
            [ "$mode" = "$group" ] || continue
            names+=("$name")
            packages+=("./$dir")
        done <"$work/selected"
        [ "${#names[@]}" -gt 0 ] || continue
        flags=(-race)
        if [ "$group" = source ]; then flags=(); fi
        mapfile -t packages < <(printf '%s\n' "${packages[@]}" | sort -u)
        pattern="^($(IFS='|'; echo "${names[*]}"))\$"
        echo "test-go-guards: running ${#names[@]} $group guard tests"
        CGO_ENABLED=1 go test "${flags[@]}" -count=1 -v -timeout={{ go_test_timeout }} -p {{ gate_test_p }} -run "$pattern" "${packages[@]}" 2>&1 | tee "$work/guards.log" || { echo "test-go-guards: a guard test failed" >&2; exit 1; }
        # A guard that was renamed, skipped or not compiled in would otherwise pass as "no tests to run".
        for name in "${names[@]}"; do
            grep -Eq "^--- PASS: $name( |$)" "$work/guards.log" || { echo "test-go-guards: guard $name did not pass" >&2; exit 1; }
        done
    done

# What a change to docs/ or AGENTS.md can break: the listed tests, then all of internal/config,
# which holds the published page checks. CI's Documentation tests job runs this.
# run the tests that read documentation
[group('check')]
[no-exit-message]
test-docs: (test-go-guards docs_tests)
    CGO_ENABLED=1 go test -race -count=1 -timeout={{ go_test_timeout }} ./internal/config

# Shard INDEX of COUNT of what test-go-scope selects: the selection when the scope is targeted or
# split, balanced as test-go balances the whole suite, and the whole suite's shard when it is full or
# cannot be computed. CI's race shards run this, so a split selection runs side by side.
# run shard INDEX of COUNT of the Go race tests this change needs
[group('check')]
[no-exit-message]
test-go-scope-shard index count:
    #!/usr/bin/env bash
    set -uo pipefail
    top="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
    self=(just --justfile {{ quote(justfile()) }} --working-directory "$top" --no-deps)
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    shard={{ quote(index + "/" + count) }}
    if ! GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go-scope >"$work/plan"; then
        echo "test-go-scope-shard: the scope could not be computed" >&2
        : >"$work/plan"
    fi
    sed 's/^/test-go-scope-shard: /' "$work/plan"
    if ! grep -Eqx 'mode (targeted|split)' "$work/plan"; then
        echo "test-go-scope-shard: running shard $shard of the whole Go race suite"
        GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go "" "$shard"
        exit $?
    fi
    sed -n 's/^package //p' "$work/plan" >"$work/selected"
    if [ ! -s "$work/selected" ]; then
        echo "test-go-scope-shard: no package selected"
        exit 0
    fi
    GATE_GO_PACKAGES_FILE="$work/selected" GOFLAGS={{ quote(caller_goflags) }} "${self[@]}" test-go "" "$shard"

# sweep the lines this branch adds for identifiers that must not be published
[group('check')]
privacy base="" head="":
    python3 .github/privacy/sweep {{ if base == "" { "" } else { "--base " + quote(base) } }} {{ if head == "" { "" } else { "--head " + quote(head) } }}

# fail when the agent request list differs from the Mac agent's copy (that repository is public)
[group('check')]
[no-exit-message]
[script('bash')]
check-agent-requests-copy ref="main":
    set -euo pipefail
    theirs="$(mktemp)"
    trap 'rm -f "$theirs"' EXIT
    curl --fail --silent --show-error --location --retry 3 --max-time 30 --output "$theirs" \
        https://raw.githubusercontent.com/m7kni/brewmdm-macos-agent/{{ quote(ref) }}/Tests/Fixtures/agent-requests.v1.json
    diff -u -L control-plane/agent-requests.v1.json -L macOS-agent/agent-requests.v1.json \
        internal/httpapi/testdata/agent-requests.v1.json "$theirs" || {
        result=$?
        if [[ $result == 1 ]]; then
            printf "The Mac agent's request list on %s differs. Please change both repositories together.\n" {{ quote(ref) }} >&2
        fi
        exit "$result"
    }

# Check the branch's changed files without running tests, type checks or the full linters.
# .githooks/pre-push runs this after `privacy`.
[group('check')]
[script('bash')]
check-loop-push:
    set -euo pipefail
    # `just setup` installs golangci-lint and sqlc here, which a shell may not have on PATH.
    if command -v go >/dev/null 2>&1 && gopath="$(go env GOPATH 2>/dev/null)" && [[ -n "$gopath" ]]; then
        PATH="$PATH:${gopath%%:*}/bin"
    fi
    base="$(git merge-base origin/main HEAD)"
    git diff --check "$base" HEAD --
    scratch="$(mktemp -d)"
    trap 'rm -f "$scratch/files" "$scratch/digest" "$scratch/queries.go"; rmdir "$scratch"' EXIT
    git diff --no-renames --name-only -z "$base" HEAD -- >"$scratch/files"
    go_files=() web=() worker=() py=()
    declare -A packages=() generated=()
    while IFS= read -r -d '' file; do
        # Deleted and renamed inputs can also make the committed output stale.
        case "$file" in
            db/schema/*|tools/schemadigest/*) generated[schema]=1 ;;
            tools/profilemanifests/*|*/builder_catalogue_generated.json|*/app-manifest-catalogue.generated.json) generated[catalogue]=1 ;;
            tools/ownerdevicefixture/*|web/e2e/fixtures/owner-device-fixture.json) generated[fixture]=1 ;;
            internal/availabilityindex/embedded/*|tools/availabilityindexgen/*) generated[registry]=1 ;;
        esac
        case "$file" in db/schema/*|db/queries/*|sqlc.yaml|internal/store/*db/*) generated[sqlc]=1 ;; esac
        case "$file" in *_test.go) ;; cmd/*.go|internal/*.go) generated[queries]=1 ;; esac
        [[ -f "$file" && ! -L "$file" ]] || continue
        case "$file" in
            *.go) go_files+=("./$file"); packages["./$(dirname -- "$file")"]=1 ;;
            web/*.ts|web/*.tsx|web/*.js|web/*.mjs) web+=("./${file#web/}") ;;
            workers/email-inbound/*.ts) worker+=("./${file#workers/email-inbound/}") ;;
            *.py) py+=("./$file") ;;
            .github/workflows/*.yml|.github/workflows/*.yaml) arbitre --profile correctness "$file" ;;
            justfile) just --fmt --check ;;
        esac
    done <"$scratch/files"
    if (( ${#go_files[@]} )); then
        unformatted="$(gofmt -l -s -- "${go_files[@]}")"
        [[ -z "$unformatted" ]] || { echo "$unformatted" >&2; exit 1; }
        golangci-lint run --allow-parallel-runners --fast-only --new-from-rev "$base" "${!packages[@]}"
    fi
    if (( ${#web[@]} )); then
        (cd web && pnpm exec prettier --check "${web[@]}" && pnpm exec oxlint "${web[@]}")
    fi
    if (( ${#worker[@]} )); then
        (cd workers/email-inbound && pnpm exec prettier --check "${worker[@]}" && pnpm exec oxlint "${worker[@]}")
    fi
    if (( ${#py[@]} )); then
        uv run --locked --managed-python ruff format --check "${py[@]}"
        uv run --locked --managed-python ruff check "${py[@]}"
    fi
    # Read-only checks for local generators. Full regeneration (including upstream schemas) stays in CI.
    for check in "${!generated[@]}"; do
        case "$check" in
            schema)
                go run ./tools/schemadigest -schema db/schema -out "$scratch/digest"
                cmp db/schema/schema.sha256 "$scratch/digest" || { echo "check-loop-push: stale db/schema/schema.sha256; run 'go generate ./db/schema' (or 'just gen') and commit the updated file" >&2; exit 1; }
                ;;
            sqlc)
                sqlc diff || { echo "check-loop-push: stale sqlc outputs; run 'just gen-store' and commit the generated files" >&2; exit 1; }
                ;;
            queries)
                go run ./internal/dbquery/cmd/gen -out "$scratch/queries.go"
                cmp internal/dbquery/queries_generated.go "$scratch/queries.go" || { echo "check-loop-push: stale internal/dbquery/queries_generated.go; run 'just gen-store' and commit the generated file" >&2; exit 1; }
                ;;
            catalogue)
                python3 -B tools/profilemanifests/generate_catalogue.py --check || { echo "check-loop-push: stale profile manifest catalogue; run 'just gen-profilemanifests' and commit the generated files" >&2; exit 1; }
                ;;
            fixture)
                go run ./tools/ownerdevicefixture --check || { echo "check-loop-push: stale web/e2e/fixtures/owner-device-fixture.json; run 'just gen-owner-device-fixture' and commit the generated file" >&2; exit 1; }
                ;;
            registry)
                go run ./tools/availabilityindexgen -verify internal/availabilityindex/embedded/registry.v1 || { echo "check-loop-push: stale availability registry; run 'just availability-index-refresh' and commit the updated registry" >&2; exit 1; }
                ;;
        esac
    done
    echo "check-loop-push: diff, changed-file format, light lint and applicable generated files passed. Tests and race checks run in CI."

# the fast local tier, run by hand: the cheap legs, then the race tests of just the
# changed Go packages and their importers when that set is small; never the heavy suite
# Selection is documented beside its weights in internal/gaterecipe/go-package-seconds.tsv. A package
# without a weight, a declared whole package, checkin, a generated, schema, store, router or
# composition change, an unknown change set or more than 180 s of weight leaves the tests to CI.
[group('check')]
[no-exit-message]
check-fast: fmt-check lint typecheck
    #!/usr/bin/env bash
    set -euo pipefail
    limit=180
    top="$(git rev-parse --show-toplevel)"
    cd "$top"
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    reasons=()
    selected=()
    weight=0
    nfiles=0
    known=1
    # The change set: everything that differs from the merge base with origin/main, committed,
    # staged, unstaged and untracked (not ignored). NUL-separated so a name with spaces survives.
    if base="$(git merge-base origin/main HEAD 2>/dev/null)" && [ -n "$base" ]; then
        { git diff -z --name-only --no-renames "$base" -- && git ls-files -z --others --exclude-standard; } | sort -zu >"$scratch/files"
        files=()
        while IFS= read -r -d '' f; do files+=("$f"); done <"$scratch/files"
        nfiles="${#files[@]}"
    else
        known=0
        files=()
        reasons+=("the change set is unknown: no merge base with origin/main")
    fi
    # Paths whose effect no importer list captures: schema, store, generated code and the shared registries.
    for f in ${files[@]+"${files[@]}"}; do
        case "$f" in
            db/*|sqlc.yaml|internal/store/*|go.mod|go.sum|cmd/brewmdmd/*.go|internal/httpapi/router.go|internal/httpapi/*openapi*.go|*_generated.*|*.generated.*|*.gen.go|*.sql.go)
                reasons+=("$f is a schema, store, generated, dependency or shared-registry path"); continue ;;
        esac
        case "$f" in
            *.go) if [ -f "$f" ] && head -n 20 "$f" | grep -Eq '^// Code generated .* DO NOT EDIT\.$'; then reasons+=("$f is a generated file"); fi ;;
        esac
    done
    if [ "$known" = 1 ]; then
        # One line per package of this module: import path, its module path, then every import its
        # tests and sources use. The module path comes from each package, not `go list -m`, which
        # prints every module of a go.work workspace and would then match no package.
        if go list -f '{{ "{{" }}.ImportPath}}|{{ "{{" }}.Module.Path}}|{{ "{{" }}join .Imports " "}} {{ "{{" }}join .TestImports " "}} {{ "{{" }}join .XTestImports " "}}' ./... >"$scratch/graph"; then
            declare -A pkgdir=()
            while IFS='|' read -r pkg module _; do
                rel="${pkg#"$module"}"; rel="${rel#/}"
                pkgdir["${rel:-.}"]="$pkg"
            done <"$scratch/graph"
            : >"$scratch/seeds"
            for f in ${files[@]+"${files[@]}"}; do
                dir="$(dirname -- "$f")"
                while :; do
                    if [ -n "${pkgdir[$dir]+x}" ]; then printf '%s\n' "${pkgdir[$dir]}" >>"$scratch/seeds"; break; fi
                    [ "$dir" = . ] && break
                    dir="$(dirname -- "$dir")"
                done
            done
            # The changed packages plus every package of the module that imports one, transitively.
            mapfile -t selected < <(awk -F'|' '
                FILENAME == ARGV[1] { seed[$0] = 1; next }
                { n = split($3, imports, " "); for (i = 1; i <= n; i++) importers[imports[i]] = importers[imports[i]] " " $1 }
                END {
                    for (p in seed) { queue[++tail] = p; seen[p] = 1 }
                    for (head = 1; head <= tail; head++) {
                        n = split(importers[queue[head]], who, " ")
                        for (i = 1; i <= n; i++) if (!(who[i] in seen)) { seen[who[i]] = 1; queue[++tail] = who[i] }
                    }
                    for (p in seen) print p
                }' "$scratch/seeds" "$scratch/graph" | sort)
        else
            known=0
            reasons+=("the Go package graph could not be listed")
        fi
    fi
    if [ "${#selected[@]}" -gt 0 ]; then
        declare -A seconds=()
        while IFS=$'\t' read -r sec name; do
            case "$sec" in ''|'#'*) continue ;; esac
            seconds["$name"]="$sec"
        done <{{ quote(go_package_seconds) }}
        read -r -a declared_whole <<<{{ quote(whole_go_packages) }}
        rows=()
        for pkg in "${selected[@]}"; do
            for whole in "${declared_whole[@]}" {{ quote(checkin_package) }}; do
                if [ "$pkg" = "$whole" ]; then reasons+=("$pkg is a whole-package unit"); fi
            done
            if [ -z "${seconds[$pkg]+x}" ]; then reasons+=("$pkg has no row in {{ go_package_seconds }}"); else rows+=("${seconds[$pkg]}"); fi
        done
        # Weights may be fractional (a measured 529.667), so sum and compare in awk, not bash arithmetic.
        if [ "${#rows[@]}" -gt 0 ]; then weight="$(printf '%s\n' "${rows[@]}" | awk '{ s += $1 } END { printf "%g", s }')"; fi
        if awk -v w="$weight" -v l="$limit" 'BEGIN { exit !(w > l) }'; then reasons+=("the selected weight ${weight} s is over ${limit} s"); fi
        # The race detector needs cgo, so a host with no C compiler cannot run these tests at all.
        cc="$(go env CC)"
        if ! command -v "${cc%% *}" >/dev/null 2>&1; then reasons+=("this host has no C compiler (${cc}), which the race detector needs"); fi
    fi
    echo "check-fast: change set ${nfiles} file(s); $([ "$known" = 1 ] && echo "${#selected[@]} package(s) selected, weight ${weight} s" || echo "unknown")"
    if [ "${#selected[@]}" -gt 40 ]; then
        printf 'check-fast: selected %s\n' "${selected[@]:0:40}"
        echo "check-fast: ... and $((${#selected[@]} - 40)) more"
    elif [ "${#selected[@]}" -gt 0 ]; then
        printf 'check-fast: selected %s\n' "${selected[@]}"
    fi
    if [ "${#reasons[@]}" -gt 0 ]; then
        echo "check-fast: Go tests left to CI (its fast set; the whole suite runs nightly); why:"
        printf 'check-fast:   %s\n' "${reasons[@]}"
    elif [ "${#selected[@]}" -eq 0 ]; then
        echo "check-fast: no Go package changed: no Go tests run"
    else
        echo "check-fast: running race tests for ${#selected[@]} package(s)"
        # CGO_ENABLED=1 explicitly: a host that exports CGO_ENABLED=0 for static builds would
        # otherwise fail here with "-race requires cgo".
        CGO_ENABLED=1 go test -race -timeout=15m -p {{ gate_test_p }} "${selected[@]}"
        echo "check-fast: Go tests passed"
    fi

# CI now decides with test-go-scope; this stays as the plain path classifier. It reads changed paths on
# stdin, one per line, and prints `full` or `readers`. `full` (every shard) when the change touches a Go file, go.mod,
# go.sum, sqlc.yaml, or anything under db/, internal/, cmd/, tools/ or api/, when stdin is empty, or
# when a line says UNKNOWN (the caller could not list the change). Otherwise `readers`: only the
# packages in race_repo_readers can be affected, and `just test-go-repo-readers` runs them.
[group('check')]
[no-exit-message]
race-scope:
    #!/usr/bin/env bash
    set -euo pipefail
    mode=readers
    seen=0
    while IFS= read -r path || [ -n "$path" ]; do
        [ -n "$path" ] || continue
        seen=1
        case "$path" in
            UNKNOWN|*.go|go.mod|go.sum|sqlc.yaml|db/*|internal/*|cmd/*|tools/*|api/*) mode=full ;;
        esac
    done
    [ "$seen" = 1 ] || mode=full
    echo "$mode"

# run the race tests of the packages whose tests read repository files beyond Go sources and db/
# scope selects all (default), ordinary (excluding internal/httpapi and internal/schema), httpapi,
# or schema; with scope=schema, shard INDEX/COUNT runs that fraction of schema_parts.
[group('check')]
[no-exit-message]
test-go-repo-readers scope="all" shard="":
    #!/usr/bin/env bash
    set -euo pipefail
    scope={{ quote(scope) }}
    shard={{ quote(shard) }}
    case "$scope" in
        all|ordinary|httpapi|schema) ;;
        *) echo "test-go-repo-readers: unknown scope '$scope' (want all, ordinary, httpapi, or schema)" >&2; exit 2 ;;
    esac
    if [ -n "$shard" ] && [ "$scope" != schema ]; then
        echo "test-go-repo-readers: shard '$shard' only applies to scope 'schema'" >&2
        exit 2
    fi
    mapfile -t packages < <(grep -v -e '^#' -e '^[[:space:]]*$' {{ quote(race_repo_readers) }})
    [ "${#packages[@]}" -gt 0 ] || { echo "test-go-repo-readers: {{ race_repo_readers }} lists no package" >&2; exit 1; }
    # Every listed package must still exist, or the list has gone stale and would silently run less.
    listed="$(go list ./...)"
    for package in "${packages[@]}"; do
        grep -Fxq "$package" <<<"$listed" || { echo "test-go-repo-readers: $package is listed in {{ race_repo_readers }} but is not a package of this module" >&2; exit 1; }
    done
    # Keep the original watchdog and package parallelism for the ordinary readers.
    export CGO_ENABLED=1
    ordinary=()
    httpapi=0
    schema=0
    for package in "${packages[@]}"; do
        case "$package" in
            {{ quote(schema_package) }}) schema=1 ;;
            {{ quote(httpapi_package) }})
                httpapi=1
                if [ "$scope" = all ]; then ordinary+=("$package"); fi
                ;;
            *) ordinary+=("$package") ;;
        esac
    done
    status=0
    if { [ "$scope" = all ] || [ "$scope" = ordinary ]; } && [ "${#ordinary[@]}" -gt 0 ]; then
        go test -race -timeout=30m -p {{ gate_test_p }} "${ordinary[@]}" || status=1
    fi
    if [ "$scope" = httpapi ]; then
        [ "$httpapi" = 1 ] || { echo "test-go-repo-readers: {{ httpapi_package }} is not listed in {{ race_repo_readers }}" >&2; exit 1; }
        go test -race -timeout=30m -p {{ gate_test_p }} {{ quote(httpapi_package) }} || status=1
    fi
    # The schema parts default to gate_test_p concurrency and can be capped separately via
    # GATE_SCHEMA_P so each part runs without cross-container CPU oversubscription. Each part is
    # one go test process, which holds its output until it ends, so the parts' reports do not mix.
    if { [ "$scope" = all ] || [ "$scope" = schema ]; } && [ "$schema" = 1 ]; then
        read -r -a all_schema <<<{{ quote(schema_parts) }}
        selected_schema=("${all_schema[@]}")
        if [ -n "$shard" ]; then
            if ! [[ $shard =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
                echo "test-go-repo-readers: shard must be INDEX/COUNT with 1 <= INDEX <= COUNT, not '$shard'" >&2
                exit 2
            fi
            idx="${BASH_REMATCH[1]}"
            count="${BASH_REMATCH[2]}"
            selected_schema=()
            for i in "${!all_schema[@]}"; do
                if [ $((i % count + 1)) -eq "$idx" ]; then
                    selected_schema+=("${all_schema[$i]}")
                fi
            done
        fi
        if [ "${#selected_schema[@]}" -gt 0 ]; then
            printf '%s\n' "${selected_schema[@]}" | GATE_FAIL_FAST=0 GOFLAGS={{ quote(caller_goflags) }} xargs -P {{ gate_schema_p }} -I PART \
                just --justfile {{ quote(justfile()) }} --working-directory "$PWD" --no-deps _test-go-schema 30m PART || status=1
        fi
    fi
    exit "$status"

# Split a serial package workload without moving proof sources or changing TestMain.
# PARTS names which of the all_parts processes to run, one after another. The top-level tests in
# untagged *_test.go files of the package's sources are dealt in name order to the parts; the last
# part is everything the others do not run (-skip), so any test this recipe does not see still runs.
[no-exit-message]
_test-go-parts package sources all_parts timeout parts:
    #!/usr/bin/env bash
    set -euo pipefail
    read -r -a all <<<{{ quote(all_parts) }}
    last="${all[-1]}"
    read -r -a requested <<<{{ quote(parts) }}
    if [ "${#requested[@]}" -eq 0 ]; then
        echo 'test-go-parts: no part to run' >&2
        exit 2
    fi
    for part in "${requested[@]}"; do
        case " ${all[*]} " in
            *" $part "*) ;;
            *) echo "test-go-parts: unknown part '$part'" >&2; exit 2 ;;
        esac
    done
    shopt -s nullglob
    candidates=({{ quote(sources) }}/*_test.go)
    shopt -u nullglob
    mapfile -t test_files < <(if [ "${#candidates[@]}" -gt 0 ]; then grep -L -E '^//(go:build|\s*\+build)' "${candidates[@]}" || true; fi)
    mapfile -t names < <(if [ "${#test_files[@]}" -gt 0 ]; then grep -hoE '^func Test[[:alnum:]_]*\(' "${test_files[@]}" | sed -e 's/^func //' -e 's/($//' | grep -Fxv TestMain | LC_ALL=C sort -u; fi)
    if [ "${#names[@]}" -lt "${#all[@]}" ]; then
        echo "test-go-parts: found ${#names[@]} tests in {{ sources }}, fewer than its ${#all[@]} parts" >&2
        exit 1
    fi
    # Deal round robin; the parts before the last name their tests, and the last skips all of those.
    declare -A dealt=()
    named=
    for i in "${!names[@]}"; do
        part="${all[$((i % ${#all[@]}))]}"
        [ "$part" != "$last" ] || continue
        dealt[$part]="${dealt[$part]:+${dealt[$part]}|}${names[$i]}"
        named="${named:+$named|}${names[$i]}"
    done
    status=0
    for part in "${requested[@]}"; do
        if [ "$part" = "$last" ]; then selector=(-skip "^($named)\$"); else selector=(-run "^(${dealt[$part]})\$"); fi
        go test {{ quote(package) }} -race -timeout={{ quote(timeout) }} -p {{ gate_test_p }} "${selector[@]}" || status=$?
        if [ "$status" -ne 0 ] && [ "${GATE_FAIL_FAST:-1}" != 0 ]; then exit "$status"; fi
    done
    exit "$status"

[no-exit-message]
_test-go-schema timeout parts=schema_parts:
    GOFLAGS={{ quote(caller_goflags) }} just --justfile {{ quote(justfile()) }} --working-directory "$PWD" --no-deps _test-go-parts {{ quote(schema_package) }} {{ quote(schema_test_sources) }} {{ quote(schema_parts) }} {{ quote(timeout) }} {{ quote(parts) }}

# run signed ADE, account-driven and Watch enrolment fixtures against PostgreSQL (Docker)
[group('check')]
[no-exit-message]
test-go-ade-fixtures:
    go test -count=1 -v -p {{ gate_test_p }} -tags=http2legacy,brewmdm_ade_fixture -run '^(TestADEIssuerFixture|TestADEEnrolFixture|TestMountedAccountDriven|TestMountedWatchEnrolmentPairing)' ./internal/mdm/enrol ./internal/httpapi ./cmd/brewmdmd

# No test runs: `true` stands in for every test binary. It is `go test` and not `go build -race` or
# `go vet` because only `go test` compiles the test packages and runs its own vet checks, which the
# race jobs then find in the cache. Release the linked test binaries between batches:
# a single invocation keeps gigabytes of temporary objects beside the growing archive.
# Build the plain cache separately with `just build`.
# compile what the Go race jobs compile, so the build cache holds it
[group('check')]
test-go-compile:
    go list -race ./... | xargs -n 16 go test -race -count=1 -exec=true

# run focused Go race tests in one package
[group('check')]
[no-exit-message]
test-go-package package filter="":
    go test ./{{ package }} -race -timeout=15m {{ if filter != "" { "-run " + filter } else { "" } }}

# run diff-scoped mutation testing on internal/mdm/command against base (default origin/main)
[group('check')]
[no-exit-message]
mutate-diff base="origin/main": _install-gremlins
    #!/usr/bin/env bash
    set -euo pipefail
    changed="$(
        {
            git diff --name-only {{ quote(base) }} -- 'internal/mdm/command/*.go' ':!internal/mdm/command/*_test.go'
            git ls-files --others --exclude-standard -- 'internal/mdm/command/*.go' ':!internal/mdm/command/*_test.go'
        } | sort -u
    )"
    if [ -z "$changed" ]; then
        echo "mutate-diff: no changed production Go files in internal/mdm/command against {{ base }} (0 mutants); pass"
        exit 0
    fi
    report="$(mktemp)"
    trap 'rm -f "$report"' EXIT
    cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    if [ "$cpus" -ge 4 ]; then
        workers=2
        test_cpu=$((cpus / 2))
        if [ "$test_cpu" -gt 4 ]; then test_cpu=4; fi
    else
        workers=1
        test_cpu="$cpus"
    fi
    set +e
    GOFLAGS={{ quote(caller_goflags) }} RAPID_NOFAILFILE=1 {{ gremlins_dir }}/gremlins unleash \
        --diff {{ quote(base) }} \
        --tags http2legacy,no_testdb \
        --threshold-efficacy 75 \
        --fail-on timed-out,errored \
        --workers "$workers" \
        --test-cpu "$test_cpu" \
        --output "$report" \
        ./internal/mdm/command
    status=$?
    set -e
    if [ "$status" -eq 10 ] && [ -s "$report" ]; then
        zero="$(python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); ms = [m for f in d.get("files", []) for m in f.get("mutations", [])]; print("yes" if all(m.get("status") == "SKIPPED" for m in ms) else "no")' "$report")"
        if [ "$zero" = "yes" ]; then
            echo "mutate-diff: 0 mutants in diff against {{ base }}; pass"
            exit 0
        fi
    fi
    exit "$status"

# run the SPA unit tests; some launch Chromium, so install it first (with system libraries in a gate run)
[group('check')]
[no-exit-message]
test-web install_flags="" shard="": build-web
    GOFLAGS={{ quote(caller_goflags) }} just _browser-install {{ quote(install_flags) }}
    cd web && pnpm run test {{ if shard == "" { "" } else { quote("--shard=" + shard) } }}

# run the email-inbound worker tests
[group('check')]
[no-exit-message]
test-worker: _worker-deps
    cd workers/email-inbound && pnpm test

# Print a port that a caller on the shared own-hardware runner can export as BREWMDM_E2E_PORT.
# Jobs share one network namespace, so a fixed port could collide across jobs
# and runs. The runner's name is brewmdm-ci-<host>-<slot>-<epoch> and no two running jobs share a
# slot, so 473<slot> is unique on the host. Any other name fails rather
# than falling back to the shared default 4173.
[script('bash')]
_ci-e2e-port:
    set -euo pipefail
    name="${RUNNER_NAME:-}"
    if [[ ! "$name" =~ ^brewmdm-ci-[0-9]+-([1-9])-[0-9]+$ ]]; then
        echo "RUNNER_NAME '$name' is not brewmdm-ci-<host>-<slot 1-9>-<epoch>; refusing to share a console port" >&2
        exit 1
    fi
    echo "473${BASH_REMATCH[1]}"

# compile every Go package
[group('build')]
build:
    go build ./...

# compile the fleet-as-code CLI to an explicit output path
[group('build')]
[positional-arguments]
build-fleet output:
    go build -trimpath -o "$1" ./cmd/brewmdm-fleet

# Build the customer-operated materialiser.
[group('build')]
build-mirror output:
    go build -trimpath -o "$1" ./cmd/brewmdm-mirror

# Optional hosted proof: run the synthetic mirror consumer with only loopback.
[group('test')]
[script('bash')]
test-offline-mirror:
    set -euo pipefail
    scratch="$(mktemp -d)"
    name="brewmdm-offline-mirror-$(basename "$scratch")"
    image="brewmdm-offline-mirror:$(basename "$scratch")"
    trap 'docker rm -f "$name" >/dev/null 2>&1 || true; docker image rm "$image" >/dev/null 2>&1 || true; rm -rf "$scratch"' EXIT
    CGO_ENABLED=0 go test -c -tags=http2legacy,offline_mirror_harness -o "$scratch/probe" ./internal/mirrormaterializer
    # Only the test executable enters the image, not the checkout or any credentials.
    docker build --tag "$image" --file - "$scratch" <<'DOCKERFILE'
    FROM docker.io/library/debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
    COPY probe /probe
    DOCKERFILE
    timeout --kill-after=5s 3m docker run --rm --name "$name" --network none --read-only \
        --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges \
        --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777 "$image" \
        /probe -test.v -test.timeout=2m -test.run '^TestOfflineMirrorInstall$' | tee "$scratch/proof.log"
    grep -Eq '^--- PASS: TestOfflineMirrorInstall \(' "$scratch/proof.log"

# Linux with Docker: the test joins the nodes to its own network namespace.
# prove two nodes and the loss of one: behind a round-robin front, on a bucket, and behind HAProxy
[group('check')]
[script('bash')]
test-two-nodes tag="":
    set -euo pipefail
    tag={{ quote(tag) }}
    [ -n "$tag" ] || tag="brewmdm-control-plane:two-nodes-$$"
    log="$(mktemp)"
    trap 'rm -f "$log"; docker image rm "$tag" >/dev/null 2>&1 || true' EXIT
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps image "$tag"
    BREWMDM_TWO_NODE_IMAGE="$tag" go test -tags=http2legacy,two_node_proof -timeout=34m -count=1 -v \
        -run '^(TestTwoNodesBehindRoundRobinFront|TestTwoNodesOnObjectStorage|TestTwoNodesBehindHAProxy)$' ./cmd/brewmdmd 2>&1 | tee "$log"
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps _require-pass "$log" TestTwoNodesBehindRoundRobinFront TestTwoNodesOnObjectStorage TestTwoNodesBehindHAProxy

# rebuild the embedded SPA bundle into internal/webui/dist
[group('build')]
build-web: _web-deps
    cd web && pnpm run build

# build the non-root container image from the protocol revision pinned in go.mod
[group('build')]
[script('bash')]
image tag="brewmdm-control-plane:unstable":
    set -euo pipefail
    scratch="$(mktemp -d)"
    trap 'rm -rf "$scratch"' EXIT
    module=github.com/m7kni/brewmdm-protocol/go
    version="$(awk -v m="$module" '$1 == m { print $2 } $1 == "require" && $2 == m { print $3 }' go.mod)"
    rev="${version##*-}"
    [[ "$rev" =~ ^[0-9a-f]{12}$ ]] || { echo "no valid protocol pin in go.mod" >&2; exit 1; }
    export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1
    # Search the protocol checkouts beside the worktree, then beside the primary checkout.
    candidates=(../brewmdm-protocol ../protocol)
    if common="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)"; then
        candidates+=("$(dirname "$(dirname "$common")")/brewmdm-protocol")
    fi
    repo=""
    for candidate in "${candidates[@]}"; do
        [ -e "$candidate/.git" ] || continue
        # Resolve an object prefix, not a branch or tag named like the pin.
        full="$(git -C "$candidate" rev-parse --disambiguate="$rev" 2>/dev/null)" || continue
        [[ "$full" =~ ^[0-9a-f]{40}$ ]] || continue
        if [ "$(git -C "$candidate" rev-parse --verify --quiet "$full^{commit}")" = "$full" ]; then
            repo="$(cd "$candidate" && pwd -P)"
            break
        fi
    done
    if [ -z "$repo" ]; then
        printf 'no protocol checkout holding %s; searched:' "$rev" >&2
        printf ' %q' "${candidates[@]}" >&2
        printf '\n' >&2
        exit 1
    fi
    source="$repo"
    printf 'Using protocol %s from %q\n' "$full" "$source"
    ctx="$scratch/context"
    mkdir "$ctx"
    if ! git -C "$repo" archive "$full" | tar -x -C "$ctx"; then
        echo "could not archive protocol $rev from the selected source" >&2
        exit 1
    fi
    # HTTPS-inspecting build networks can supply their trusted PEM bundle.
    build_options=()
    if [ -n "${BREWMDM_BUILD_CA_BUNDLE:-}" ]; then
        build_options+=(--secret "id=build_ca,src=$BREWMDM_BUILD_CA_BUNDLE")
    fi
    docker build "${build_options[@]}" --build-context "protocol=$ctx" --tag '{{ tag }}' .

# check that a published image (REPOSITORY@sha256:DIGEST) has both platforms, the commit's revision label, provenance and an SBOM
[group('check')]
[positional-arguments]
image-verify image revision:
    go run ./tools/imageverify -image "$1" -revision "$2"

# regenerate committed artifacts: schema digest, embeds and sqlc stores
[group('gen')]
gen:
    go generate ./...
    env -u GOFLAGS just gen-profilemanifests
    env -u GOFLAGS just gen-store

# Refresh the console index from reviewed local preference manifests and the Apple catalogue.
[group('gen')]
gen-profilemanifests:
    python3 -B tools/profilemanifests/generate_catalogue.py

# rewrite api/device-routes.v1.json from the device host gate
[group('gen')]
gen-device-routes:
    go test ./internal/httpapi -count=1 -run '^TestDeviceRouteListIsCurrent$' -update-device-routes

# Regenerate the canonical Owner device fixture through its existing generator
[group('gen')]
gen-owner-device-fixture:
    go generate ./tools/ownerdevicefixture

# rewrite the published API reference from the served OpenAPI document
[group('gen')]
gen-api-reference:
    go test ./internal/httpapi -run '^TestAPIReferenceMatchesServedDocument$' -count=1 -args -update-api-reference

# download the signed Homebrew feeds, check their signatures and rebuild the embedded availability
# registry for image publication and scheduled refreshes. Requires network access.
[group('gen')]
[script('bash')]
availability-index-refresh mode="strict":
    set -euo pipefail
    statements=$(mktemp -d)
    trap 'rm -rf "$statements"' EXIT
    registry=internal/availabilityindex/embedded/registry.v1
    candidate="$statements/registry.v1"
    if go run ./tools/availabilityfeeds -out "$statements" &&
        go run ./tools/availabilityindexgen -refresh -out "$candidate" -generator-version availabilityindexgen-1 -source-as-of "$(cat "$statements/source-as-of")" \
            -input "$statements/formula.json" -input "$statements/cask.json" &&
        go run ./tools/availabilityindexgen -verify "$candidate"; then
        mv "$candidate" "$registry"
        mv "$candidate.sha256" "$registry.sha256"
    elif [[ {{ quote(mode) }} != release ]]; then
        exit 1
    elif go run ./tools/availabilityindexgen -verify "$registry" -fallback; then
        warning='Warning: Homebrew availability refresh failed. This image uses the verified snapshot from the checkout. Check the feed errors in the build log.'
        echo "$warning" >&2
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "$warning" >> "$GITHUB_STEP_SUMMARY"
        fi
    else
        echo 'Cannot publish the image. The Homebrew refresh failed and the committed availability snapshot is unusable. Refresh it and retry.' >&2
        exit 1
    fi

# write the embedded availability registry from statement files (-input) and dates (-built-at, -source-as-of)
[group('gen')]
availability-index-gen *args:
    go run ./tools/availabilityindexgen -out internal/availabilityindex/embedded/registry.v1 -generator-version availabilityindexgen-1 {{ args }}

# verify the committed availability registry: structure, ceilings and its recorded digest
[group('check')]
availability-index-verify:
    go run ./tools/availabilityindexgen -verify internal/availabilityindex/embedded/registry.v1

# generate typed database queries without compiling unrelated packages
[group('gen')]
gen-store:
    sqlc generate
    go run ./internal/dbquery/cmd/gen

# fetch the public Homebrew formula index and the OSV package-ecosystem exports into a new directory and merge the exports (no credential)
[group('advisory')]
[script('bash')]
advisory-capture dir:
    set -euo pipefail
    dir={{ quote(dir) }}
    mkdir "$dir" "$dir/osv"
    base=https://osv-vulnerabilities.storage.googleapis.com
    # GIT (repository-only records, no package) and the distro ecosystems carry no
    # package coordinate a Homebrew formula can map to, and the whole export is
    # over the generator's 512 MiB input bound.
    ecosystems=(OSS-Fuzz PyPI npm Go crates.io RubyGems Maven NuGet Packagist Hex Pub Hackage CRAN opam SwiftURL Julia "GitHub Actions")
    fetched_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    curl -sSf -o "$dir/formula.json" https://formulae.brew.sh/api/formula.json
    tap_head="$(curl -sSf https://api.github.com/repos/Homebrew/homebrew-core/commits/HEAD -H 'Accept: application/vnd.github.sha')"
    : > "$dir/osv-sources.tsv"
    for eco in "${ecosystems[@]}"; do
        file="$dir/osv/${eco// /_}.zip"
        url="$base/${eco// /%20}/all.zip"
        generation="$(curl -sSfI "$url" | tr -d '\r' | sed -n 's/^x-goog-generation: //Ip')"
        curl -sSf -o "$file" "$url"
        printf '%s\t%s\t%s\t%s\n' "$eco" "$generation" "$(wc -c < "$file" | tr -d ' ')" "$({{ sha256 }} "$file" | cut -d' ' -f1)" >> "$dir/osv-sources.tsv"
    done
    python3 -I - "$dir/osv-merged.zip" "$dir"/osv/*.zip <<'PY'
    import sys, zipfile
    out, *ins = sys.argv[1:]
    members = []
    for path in ins:
        eco = path.rsplit("/", 1)[-1][:-4]
        with zipfile.ZipFile(path) as z:
            members += [(eco + "/" + i.filename, path, i.filename) for i in z.infolist() if i.filename.endswith(".json")]
    members.sort()
    with zipfile.ZipFile(out, "w") as dst:
        opened = {}
        for name, path, member in members:
            if path not in opened:
                opened = {path: zipfile.ZipFile(path)}
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            dst.writestr(info, opened[path].read(member), zipfile.ZIP_DEFLATED, 6)
    PY
    printf 'FETCHED_AT=%s\nTAP_HEAD=%s\nOSV_GENERATION=%s\n' "$fetched_at" "$tap_head" "merged-$(cut -f1,2 "$dir/osv-sources.tsv" | tr ' ' '_' | tr '\t\n' '=,' | sed 's/,$//')" > "$dir/capture.env"
    cat "$dir/capture.env" "$dir/osv-sources.tsv"
    {{ sha256 }} "$dir/formula.json" "$dir/osv-merged.zip"

# generate the inert candidate catalogue from a captured directory: stdout is the catalogue, gzip -n when the output path ends .gz
[group('advisory')]
[script('bash')]
advisory-candidate dir version output='-':
    set -euo pipefail
    dir={{ quote(dir) }}
    # shellcheck disable=SC1091
    . "$dir/capture.env"
    go run ./cmd/advisory-catalogue \
        -homebrew "$dir/formula.json" -osv "$dir/osv-merged.zip" \
        -prior internal/advisory/catalogue.json -version {{ quote(version) }} \
        -generated-at "$FETCHED_AT" \
        -homebrew-source-url https://formulae.brew.sh/api/formula.json -homebrew-fetched-at "$FETCHED_AT" -homebrew-tap-git-head "$TAP_HEAD" \
        -osv-source-url https://osv-vulnerabilities.storage.googleapis.com/ -osv-fetched-at "$FETCHED_AT" -osv-generation "$OSV_GENERATION" \
        -output - > "$dir/candidate.json"
    case {{ quote(output) }} in
        -) cat "$dir/candidate.json" ;;
        *.gz) gzip -9n < "$dir/candidate.json" > {{ quote(output) }} ;;
        *) cp "$dir/candidate.json" {{ quote(output) }} ;;
    esac

# write the third-party notices the image ships and the console links to
[group('gen')]
gen-notices: _install-go-licenses _web-deps
    python3 -B tools/notices/notices.py go --go-licenses {{ go_licenses_dir }}/go-licenses
    python3 -B tools/notices/notices.py npm

# fail if the third-party notices are out of date or a dependency's licence is not allowed
[group('check')]
notices-check: notices-check-go notices-check-npm

[group('check')]
notices-check-go: _install-go-licenses
    python3 -B tools/notices/notices.py go --go-licenses {{ go_licenses_dir }}/go-licenses --check

[group('check')]
notices-check-npm: _web-deps
    python3 -B tools/notices/notices.py npm --check

# fail if regeneration would change a committed artifact
[group('check')]
[script('bash')]
gen-check:
    set -euo pipefail
    untracked="$(git ls-files --others db/schema/ | grep '\.sql$' || true)"
    if [ -n "$untracked" ]; then
        echo "gen-check: untracked files in db/schema/:"
        printf '  %s\n' $untracked
        echo "The schema digest would describe content that is not in git."
        echo "Commit them, or run the gate in a clean worktree."
        exit 1
    fi
    # Compare the generated paths themselves before and after regenerating, not git's view of
    # them: a new file added intent-to-add (git add -N) shows in `git diff` as a change under
    # internal/store/*db even when regenerating leaves it exactly as it is.
    generated=(
        db/schema/schema.sha256
        internal/mdm/schema
        internal/store/*db
        internal/dbquery/queries_generated.go
        web/e2e/fixtures/owner-device-fixture.json
        web/e2e/fixtures/pppc-editor-descriptor.json
        web/e2e/fixtures/sysext-editor-descriptor.json
        web/e2e/fixtures/filevault-editor-descriptor.json
        web/src/features/mdm-profiles/baseline-editor-descriptors.generated.json
        web/src/features/mdm-profiles/profile-baseline-editor-descriptors.generated.json
    )
    digest() {
        local path mode kind payload
        find "${generated[@]}" \( -type f -o -type l \) -print0 | LC_ALL=C sort -z |
            while IFS= read -r -d '' path; do
                mode="$({{ stat_mode }} "$path")" || return
                if [ -L "$path" ]; then
                    kind='link'
                    # Keep trailing newlines in the target without following the link.
                    payload="$(readlink -n "$path" && printf '.')" || return
                    payload="${payload%.}"
                else
                    kind='file'
                    payload="$({{ sha256 }} < "$path")" || return
                    payload="${payload%% *}"
                fi
                # macOS stat includes type bits; keep only permissions, including special bits.
                printf '%s %04o %q %q\n' "$kind" "$((8#$mode & 07777))" "$path" "$payload"
            done
    }
    before="$(digest)"
    go run ./tools/migrationcheck
    go generate ./...
    go run ./tools/migrationcheck
    go run ./tools/ownerdevicefixture --check
    python3 -B tools/profilemanifests/generate_catalogue.py --check
    sqlc diff
    after="$(digest)"
    if ! changed="$(diff <(printf '%s\n' "$before") <(printf '%s\n' "$after"))"; then
        echo "gen-check: regenerating changed these generated files (< before, > after):" >&2
        printf '%s\n' "$changed" >&2
        exit 1
    fi

# provision checksum-locked SBOM validators and prove adapter acceptance and rejection
[group('check')]
[no-exit-message]
[script('bash')]
sbom-contract dest=sbom_tools_dir arch=(if arch() == "aarch64" { "arm64" } else { "amd64" }):
    set -euo pipefail
    internal/sbom/validation/provision-linux-tools.sh "{{ dest }}" "{{ arch }}"
    export BREWMDM_TEST_JAVA_HOME="{{ dest }}/jdk"
    export BREWMDM_TEST_JENA_HOME="{{ dest }}/jena"
    export BREWMDM_TEST_SPDX_TOOLS_JAR="{{ dest }}/tools-java/tools-java-2.0.4-jar-with-dependencies.jar"
    log="$(mktemp)"
    trap 'rm -f "$log"' EXIT
    go test ./internal/sbom/validation -run TestExecutableAdaptersRunProvisionedTools -count=1 -v 2>&1 | tee "$log"
    GOFLAGS={{ quote(caller_goflags) }} just --no-deps _require-pass "$log" TestExecutableAdaptersRunProvisionedTools

# bring up the local reference stack; long-running, ctrl-c to stop
[group('dev')]
run:
    docker compose up --build

# remove caches and installed dependencies that setup and build reproduce
[group('build')]
clean:
    rm -rf web/node_modules workers/email-inbound/node_modules spec/node_modules
    rm -rf web/test-results web/playwright-report web/playwright-timing.txt
    rm -rf web/.tmp-adherence-* web/screenshots
    find web -maxdepth 1 -name '*.tsbuildinfo' -delete
    rm -rf "{{ sbom_tools_dir }}"

# install Playwright's Chromium for a recipe that runs it. Without --with-deps (a developer machine) that
# is the browser download alone. With it (hosted CI) the browser is
# installed without system packages first and its shared libraries are then checked with ldd: when none
# is missing, apt is never contacted, so a stalled package mirror cannot consume the job's timeout. Only
# a missing library runs Playwright's `install-deps`, with apt held to short network timeouts and a few
# retries through an APT_CONFIG file, and the whole install bounded by BREWMDM_BROWSER_APT_TIMEOUT
# seconds (default 300). A stalled or failed install, or libraries still missing afterwards, fails the
# recipe with a message naming each missing library; the browser is never assumed to start. Off Linux
# there are no system packages to install. Flags other than --with-deps go to `playwright install`.
[script('bash')]
_browser-install install_flags='':
    set -euo pipefail
    read -r -a words <<<{{ quote(install_flags) }}
    with_deps=0
    flags=()
    for word in ${words[@]+"${words[@]}"}; do
        if [ "$word" = "--with-deps" ]; then with_deps=1; else flags+=("$word"); fi
    done
    cd web
    pnpm exec playwright install ${flags[@]+"${flags[@]}"} chromium
    [ "$with_deps" = 1 ] || exit 0
    [ "$(uname -s)" = Linux ] || exit 0

    fail() {
        if [ "${GITHUB_ACTIONS:-}" = true ]; then echo "::error::$*" >&2; else echo "browser-install: $*" >&2; fi
        exit 1
    }
    browser_binaries() {
        local root bin
        root="${PLAYWRIGHT_BROWSERS_PATH:-${XDG_CACHE_HOME:-$HOME/.cache}/ms-playwright}"
        for bin in "$root"/chromium-*/chrome-linux*/chrome \
            "$root"/chromium_headless_shell-*/chrome-headless-shell-linux*/chrome-headless-shell \
            "$root"/chromium_headless_shell-*/chrome-linux*/headless_shell; do
            if [ -f "$bin" ]; then printf '%s\n' "$bin"; fi
        done
    }
    # sets $missing to the shared libraries the installed browsers cannot find; returns 1 when that cannot be told
    missing=""
    check_libraries() {
        missing=""
        command -v ldd >/dev/null 2>&1 || return 1
        local bin listing found=0
        while IFS= read -r bin; do
            found=1
            listing="$(ldd "$bin" 2>&1 || true)"
            missing="$missing $(printf '%s\n' "$listing" | awk '/not found/ { print $1 }')"
        done < <(browser_binaries)
        [ "$found" = 1 ] || return 1
        missing="$(printf '%s\n' $missing | awk 'NF && !seen[$0]++' | tr '\n' ' ')"
        missing="${missing% }"
    }

    if check_libraries; then
        if [ -z "$missing" ]; then
            echo "browser-install: Chromium's shared libraries are already present; not running apt"
            exit 0
        fi
        echo "browser-install: Chromium is missing shared libraries: $missing" >&2
    else
        echo "browser-install: cannot tell whether Chromium's shared libraries are present (no ldd, or no browser binary found); installing system dependencies" >&2
    fi

    limit="${BREWMDM_BROWSER_APT_TIMEOUT:-300}"
    apt_config="$(mktemp)"
    trap 'rm -f "$apt_config"' EXIT
    printf '%s\n' 'Acquire::http::Timeout "20";' 'Acquire::https::Timeout "20";' 'Acquire::Retries "2";' 'DPkg::Lock::Timeout "120";' >"$apt_config"
    install_deps=(pnpm exec playwright install-deps chromium)
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
        # sudo drops the environment, so APT_CONFIG is set by env on the far side of it, and the CLI is
        # run by its path because pnpm and its corepack state belong to this user
        install_deps=(sudo -n env "APT_CONFIG=$apt_config" "PATH=$PATH" "$PWD/node_modules/.bin/playwright" install-deps chromium)
    fi
    status=0
    APT_CONFIG="$apt_config" timeout --kill-after=10 "$limit" "${install_deps[@]}" || status=$?
    names="${missing:-unknown, ldd could not list them}"
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        fail "installing Chromium's system dependencies did not finish in ${limit}s (the package mirror is stalled). Missing libraries: $names. Retry the job, or use a runner image that carries them."
    elif [ "$status" -ne 0 ]; then
        fail "installing Chromium's system dependencies failed with status $status. Missing libraries: $names."
    fi
    if check_libraries && [ -n "$missing" ]; then
        fail "Chromium is still missing shared libraries after installing system dependencies: $missing"
    fi
    echo "browser-install: Chromium's system dependencies are installed"

_web-deps:
    cd web && pnpm install --frozen-lockfile

_worker-deps:
    cd workers/email-inbound && pnpm install --frozen-lockfile

_spec-deps:
    cd spec && pnpm install --frozen-lockfile

# build the console and prove the server embeds and serves that bundle; a failed build or a broken bundle fails here
[group('check')]
[no-exit-message]
bundle-check: build-web
    CGO_ENABLED=1 GOFLAGS={{ quote(trim(caller_goflags + " -tags=http2legacy,console_bundle")) }} go test ./internal/webui -race -timeout=15m

# generate a new self-host SCEP hierarchy with separate offline root custody
[group('infra')]
mdm-bootstrap directory:
    go run ./cmd/brewmdmd mdm-bootstrap '{{ directory }}'

# create an issuing key and a certificate request for your own certificate authority to sign
[group('infra')]
mdm-issuing-request directory:
    go run ./cmd/brewmdmd mdm-issuing-request '{{ directory }}'

# build the SCEP runtime material from the issuing certificate and chain your certificate authority returned
[group('infra')]
[positional-arguments]
mdm-issuing-install directory certificate chain:
    go run ./cmd/brewmdmd mdm-issuing-install "$1" "$2" "$3"

# Generate a private, signed MDM enrollment profile from the configured instance.
[group('infra')]
[positional-arguments]
mdm-enrollment-profile certificate output access_rights="8191":
    go run ./cmd/brewmdmd mdm-enrollment-profile "$1" "$2" "$3"

# Import an existing push identity from private local key and public certificate files.
[group('infra')]
[positional-arguments]
mdm-import-push key certificate account_hint:
    go run ./cmd/brewmdmd mdm-import-push "$1" "$2" "$3"

# Fetch independently of the checks. A network retry must never rerun a failing test.
[script('bash')]
_ci-go-deps target='' tags='':
    set -euo pipefail
    target={{ quote(target) }}
    tags={{ quote(tags) }}
    if [ -n "$target" ]; then
        # Web and image verification have no protocol checkout.
        # A -tags argument replaces the one in GOFLAGS, so extra tags keep http2legacy.
        fetch=(go list -mod=readonly ${tags:+"-tags=http2legacy,$tags"} -deps -test "$target")
    else
        scratch="$(mktemp -d)"
        trap 'rm -rf "$scratch"' EXIT
        cp go.mod go.sum "$scratch/"
        fetch=(go mod download -modfile="$scratch/go.mod")
    fi
    timeout -k 10 120 "${fetch[@]}" >/dev/null || timeout -k 10 120 "${fetch[@]}" >/dev/null

# The main cache writer and its readers use the same versioned binary. A
# fallback compiler archive may contain older tools, which never go on PATH.
[script('bash')]
_ci-go-tool tool:
    set -euo pipefail
    tool={{ quote(tool) }}
    case "$tool" in
        golangci-lint) module=github.com/golangci/golangci-lint/v2/cmd/golangci-lint; version={{ golangci_version }} ;;
        sqlc) module=github.com/sqlc-dev/sqlc/cmd/sqlc; version={{ sqlc_version }} ;;
        arbitre) version={{ arbitre_version }} ;;
        *) echo "Unknown CI Go tool: $tool" >&2; exit 1 ;;
    esac
    dir="${GO_CI_TOOLS:-$RUNNER_TEMP/pinned-tools}/$tool-$version"
    if [ ! -x "$dir/$tool" ] && ! command -v "$tool" >/dev/null 2>&1; then
        if [ "$tool" = arbitre ]; then
            GOFLAGS={{ quote(caller_goflags) }} just --no-deps _install-arbitre "$dir"
        else
            # Keep tool compilation out of the cache that every Go check restores.
            export GOCACHE="$RUNNER_TEMP/go-tool-build" GOBIN="$dir" CGO_ENABLED=0 GOFLAGS=
            timeout -k 10 300 go install -ldflags='-s -w' "$module@$version" ||
                timeout -k 10 300 go install -ldflags='-s -w' "$module@$version"
        fi
    fi
    if [ -x "$dir/$tool" ]; then
        export PATH="$dir:$PATH"
        printf '%s\n' "$dir" >> "$GITHUB_PATH"
    fi
    case "$tool" in
        golangci-lint) have=$(golangci-lint --version | awk '{print $4}') ;;
        sqlc) have=$(sqlc version) ;;
        arbitre) have=$(arbitre --version | head -1) ;;
    esac
    [ "${have#v}" = "${version#v}" ] || { echo "$tool $have on PATH, the justfile pins $version" >&2; exit 1; }
    printf '%s %s\n' "$tool" "$have"

# x/tools/go/packages loads this graph for golangci-lint, including compiler
# exports for test variants and the dependencies that go build ./... omits.
_ci-go-lint-exports:
    go list -buildvcs=false -pgo=off -compiled -deps -export -test ./... >/dev/null

# Pause or release Renovate auto-merge while this loop owns the queue
[group('infra')]
loop-renovate action run:
    python3 -B internal/gaterecipe/loop_renovate.py {{ quote(action) }} {{ quote(run) }}

# required-check state of a commit on main: exit 0 green, 1 red, 2 pending or unread
[group('check')]
[no-exit-message]
ci-status sha:
    #!/usr/bin/env bash
    set -uo pipefail
    sha={{ quote(sha) }}
    code=$(gh api "repos/m7kni/brewmdm-control-plane/commits/$sha/check-runs?filter=latest&per_page=100" \
        --jq '[.check_runs[] | select(.name == "ci-success")] | max_by(.started_at)
            | if . == null or .status != "completed" then 2 elif .conclusion == "success" then 0 else 1 end' 2>/dev/null) || exit 2
    exit "${code:-2}"
