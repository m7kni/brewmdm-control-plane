# Control-plane agent notes

Topic notes moved out of `AGENTS.md` so they load only when relevant. `AGENTS.md` indexes each
section with the trigger for reading it.

## Migration runner bounds

The migration runner defaults to a **5-second lock wait, 60 seconds per statement and 120 seconds
for the whole apply**, including pool acquisition and the transaction. Operators can widen these
with `BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS`, `BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS` and
`BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS`. Values are validated positive whole seconds; malformed,
zero or negative values fail configuration loading. An earlier caller deadline still wins. A second
starter still has to acquire the same advisory lock.

Pending steps apply as one atomic transaction, with one split: a step marked
`-- brewmdm-transaction-budget: bounded` (only 032 today). Its budget (lock 250 ms, statement 1 s,
transaction 2 s) bounds that step alone: when it is pending, the runner commits the unmarked run
before it, then the marked step in its own budgeted transaction (releasing its locks at that
commit), then the unmarked run after it. An interrupted chain stops at a committed ledger digest and
the next start walks forward from there. Do not extend the budget back over the surrounding chain;
the owner ruled it applies to the marked step itself. 032's immutable header still says its locks
are held "through the whole-chain transaction": it predates this change and must not be edited.
Widening a bound is not permission to add another split, retry a migration automatically, or
replace the forward ledger with a database reset.

Immutable 067 drops/re-adds the `audit_events` channel-rebind CHECK, backfills
`subjectKind`, and validates the constraint. Its first ALTER holds ACCESS EXCLUSIVE
through the enclosing transaction, including both scans. Large audit tables can
exhaust the normal statement/apply bounds. Recover by allowing rollback, inspecting
contention and retrying in an upgrade window with explicit finite migration-budget
overrides, not by editing 067, raising test watchdogs or resetting a database.
Operator steps are in the migration interruption budgets section of
`docs/server-operations.md`.

## Schema fragment numbering detail

**Current fragments use exactly 12 zero-padded decimal digits**, preserving ordinals, gaps and
suffixes. Allocate above the greatest allocated ordinal and after every dependency; never reuse an
ordinal. The existing duplicate ordinal 77 keeps its filename tie-break. Equal-width prefixes make
`internal/schema/source.go` numeric order match sqlc's lexical directory order (`schema: db/schema`),
including 999→1000 and 9999→10000. The range ends at 999,999,999,999, beyond normal-growth needs.
`Build` retains two-/three-digit names only for historical reconstruction and isolated legacy
fixtures; it refuses mixed legacy/canonical sets. Do not add legacy production filenames.

## Go test watchdog

Both Go test recipes use an explicit 15-minute per-package process watchdog. The unchanged schema
suite reached 582–596 seconds on the heavy CI runner with 37 immediate and 37 final migration
proofs; Go's implicit 10-minute alarm later expired while the active fresh-schema test was only
four seconds old. This is not a migration deadline: the 5-second lock, 60-second statement and
120-second apply defaults,
cancellation/rollback assertions and complete migration proof paths remain unchanged. Never trim
those proofs or raise runtime budgets to fit a test-process alarm.

`just test-go` declares complete HTTP API, cohort, ADE, declarative and layercompose units in `whole_go_packages`: historically the five longest whole-package estimates. After main completes, it runs each discovered unit serially in declaration order, then starts checkin. No test-name split or selector is used for these whole packages. Package-balanced `just test-go-shard` assigns the same units exactly once by ordinary package keys. The weights are estimates, not present-speed truth. Discovery determines coverage; stale or missing weights affect balancing only.

`internal/mdm/checkin` runs as three `go test -run` shards, one process, container and watchdog each (whole, it comes close to the 15 minute limit). Its tests read unexported state, so unlike `internal/httpapi` they cannot move to other packages. `just test-go` reads the lists under `internal/mdm/checkin/testdata/shards/` when checkin is discovered, and leaves checkin and declared whole units out of the main package phase. Main, each whole package and checkin phases never overlap; the peak is the larger of `gate_test_p` and the number of checkin lists (three), not their sum. A new top-level Test, Example or Fuzz function goes in exactly one list, the one with the least measured time, with no leading or trailing whitespace; `TestShardsCoverEveryRunnableFunctionExactlyOnce` in `internal/mdm/checkin/shardguard` fails otherwise, and its recipe test drives `just test-go` against a stub `go`. Focused `just test-go-package internal/mdm/checkin <regex>` and `just test-go <regex>` still run the package whole.

A `shared_*` helper under `internal/httpapi/integrationtest/*suite/` is a mirrored copy of a helper in `internal/httpapi`: change both copies together. `TestSplitSuitesStayWiredIntoTheGate` compares them and fails on drift.

## Things that are already true and get re-derived otherwise

- `device_homebrew_inventory_current_packages.facts` is jsonb holding the whole package record —
  including `installed[].installedOnRequest`, which is on the wire, stored, and read by the package
  rollups (`db/queries/inventory/acceptance.sql`, `internal/packagerollup`).
- Dependency edges exist: `db/schema/000000000105_dependency_edges.sql` defines observation, head and
  current-projection tables, and `internal/dependencyedge/service.go` ingests the protocol document into
  them. These are endpoint observations of declared and installed edges; they are retention or demand
  evidence, not upstream-authoritative dependency closure for mirror materialisation.
- Device facts exist and are fully wired: `db/schema/000000000102_device_facts.sql`,
  `internal/devicefacts/service.go`, consumed by `internal/groups/dynamic.go`,
  `internal/ownerread/service.go` and `internal/export/export.go`. Facts are `jsonb`, so there are no
  per-platform columns. `db/schema/000000000081_device_metadata.sql` is custodian assignments and
  operator notes only, and the enrolment schemas carry no facts.
- `catalogue_metadata` containing a package name means policy **permits** it, not that it is
  installed. Asserting on it passes trivially — assert on the observation id, `collected_at`, and a
  `device_homebrew_inventory_package_changes` row.
- MDM device reads include the FileVault verdict and its profile/layer/custody dependencies.
  `internal/mdm/deviceread/service_test.go` loads the complete canonical schema; keep its real
  endpoint approval and correlation actor/session/idempotency metadata rather than restoring
  permissive DDL shims. Browser MDM responses require `fileVault`: a verdict for `observed`,
  `null` for `unavailable`. Copy the server-shaped canonical fixture instead of omitting the key
  or weakening the strict parser. Missing fixture dependencies can surface as device-read
  unavailability or a declarations-load error even when unrelated assertions look correct.
- Typed device-facts versions: 1 to 5 are stored formats (5 is current and the only one written;
  **the next stored version must be 7**). 6 is a presentation-only Mac view: never stored in the
  projection table (the version column stops at 5), but export files persist its bytes, so it is
  frozen: its item list is a literal (`macOSViewItems`) and a Mac view never changes in place; a
  later Mac view takes a new version number. `statusfacts.PlatformView` presents a Mac read,
  export and owner read as version 6, the version 5 items without the four iOS-only ones, and an
  iPhone read as the whole version 5 document (no registered version names the iOS subset). Both
  platform subscriptions are generated from the pinned Apple schema
  (`internal/mdm/declarative/status_registry.go`, with one named exclusion map for credentials and
  protocol-channel items); a new typed item needs a typed version and the web parser entry.
  Consumers that take a presented document back to storage shape call `statusfacts.Upgrade`,
  which accepts version 6.

An iPhone's typed `app.managed.list` (stored from its own subscription) is what
`appsbooks.LatchReportedOwnershipTx` latches iOS 17.2 and later app ownership from
(`TestIPhoneOwnershipLatchesFromTheTypedManagedAppList`). The Devices export and the owner device
fixture present a correlated Mac's typed facts as the Mac view (`statusfacts.PlatformView` over the
Mac subscription, version 6), the same as the owner read, never the whole current document. A
platform's typed rows are cleaned by that platform's next report, not by a sweep: an iPhone row that
holds an item outside its subscription (stored before the per-platform ingest filter) keeps it until
the device next reports, when ingest clears it to unreported. The three Mac-only typed items
(`package.list`, `diskmanagement.filevault.enabled`, `services.background-task`) are the only
possible leftovers on an iPhone row. An iPhone's read presents its whole document (no registered
version names the iOS subset, so `PlatformView` returns it unchanged), so a leftover value shows on
that read until the next report, which clears leftovers only when status subscriptions are enabled
and the target OS resolves. No migration rewrites those rows: the data is the device's own
report, developer databases may be wiped, and a jsonb rewrite would have to keep each document's
version and provenance invariants.

## Schema rename commit custody

A schema rename must commit both the canonical destination and the legacy predecessor removal.
Use `git diff --cached --name-only --no-renames -z` when constructing an explicit commit path list:
rename-aware `--name-only` lists only the destination, so `git commit -- <destinations>` can publish
both catalogues while leaving the removals staged.

For a clean schema surface, migrationcheck compares HEAD with its immediate first parent. A complete
corrected tree whose parent is the incomplete mixed catalogue still fails that check. Preserve the
history and parser refusal; the subsequent valid-tree commit must establish a valid immediate parent.
Do not weaken mixed-format validation or rewrite history to hide the custody failure.

Clean committed multi-step merges support only additive canonical-fragment batches. The checker
reconstructs canonical-order intermediate Build SQL, preserves each immediate parent's committed
migration/snapshot bytes, and applies the unchanged one-step validator at every transition.
Non-additive or differently ordered batches remain fail-closed. A linear-tip gate does not qualify
merge ancestry: replay the original failing merge when repairing this surface, rather than relying
on a later documentation-only commit to pass.

## Settled qualification traps

Full gates run in a fresh isolated checkout. `fmt-check` reads tracked and untracked-not-ignored Go
files only, so ignored receipts under `codex/` are not gate inputs; never reformat or delete them.

Dependency-edge conformance tests read protocol vectors at `.private-dependencies/protocol`, which
must be the exact `go.mod`-pinned revision. CI checks them out there. A local
fallback run in a nested worktree needs that path as a symlink to a clean protocol checkout OUTSIDE
the gate tree at the pinned revision (verify it first); a current-main checkout is not the pinned
contract. Missing vectors fail those
tests before any decoder assertion: fix the setup, never skip the cases or weaken the formatter.

Raw unsigned-profile validation retains its envelope, key-path and target contract; generated
editor validation is not proof of general required-field or scalar-value enforcement at raw upload.
When normalizing a generated array-item marker, qualify the actual parsed array and dictionary
items before flattening keys: flattened paths alone cannot distinguish a dictionary from an array.

Migration-specific tests select their immutable migration ID and its exact predecessor snapshot,
not the latest migration step. A numeric fragment prefix is not an immutable catalogue: later work
can fill an earlier reserved ordinal. Reconstruct the historical snapshot and that immutable step's
schema delta (for a single-fragment addition, only its own fragment); preserve fixed digests, ledger
and custody assertions. Later legitimate migrations
must not invalidate an older step's custody proof.

Local browser Fetch Metadata evidence must come from actual same-origin HTTP transport.
Playwright-routed or fulfilled requests can omit Sec-Fetch headers even in `allHeaders()`; the
test-only wire receiver `web/e2e/fixtures/p1-wire-server.mjs` starts automatically through the ordinary
smoke Playwright webServer. Synthetic API responses prove UI and wire behaviour, not production
validation. Unattended qualification requires the configured application port to be empty before
and after fresh helper startup. Use the canonical local-origin helper and `BREWMDM_E2E_PORT`:
4173 is only the unset default. Do not override the configured port to match an assumed probe target.
A resource proof must
exercise that actual port, include an occupied negative control, and fail on unavailable probe
tools or unexpected probe errors. A missing `lsof` command inside a shell `if` is not evidence of
an empty port. These rules describe proof custody, not permission to reopen a parked feature.

## MDM authentication-generation evidence

An enrolment UUID survives reauthentication. Current DDM facts therefore require the
device-channel `authentication_generation` and matching report/projection provenance;
timestamps, a serial match or an unchanged UUID cannot establish currentness. Legacy NULL
attribution stays unproven. Use the shared `statusfacts` readers for direct and batched
consumers, including retained list-element and last-applied-report witnesses.
sqlc cannot splice the shared predicate: `ListMDMDeclarativeReadStatusFacts` and its budget query carry its
text; `TestSQLCStatusFactReadersCarryTheSharedGenerationPredicate` derives every sqlc reader of
`mdm_declaration_status_facts` from `db/queries` and requires the exact predicate for its alias as its own
WHERE/AND conjunct (a new reader without it fails; inline Go readers use the Go functions). The device tab's `LastFullReportAt` survives partial
reports, so it needs a current-generation `FullReport=true` report as well as a current last report
(`CurrentGenerationFullReportPredicate`). The declarations read route applies the same two report predicates to
its ingest timestamps, and the device tab shows `enrolment.ddm_client_capabilities` only while a
current-generation `management.client-capabilities` fact exists; `manifestWithheld` follows the shown value and
the stored manifest, which the reads and the sweep keep until the first report (the console parser requires
`manifestWithheld == (capabilities != advertised && assignedCount > 0 && every declaration is unexpected)`).

Targeted capture remains default-off. Its optional enrolment selector admits one existing
device-channel enrolment and requires committed Authenticate and signed Connect witnesses.
Pair acceptance is serialized against lifecycle changes; artifacts describe that historical
acceptance point, not device state at a later filesystem write. Never manufacture a witness
by reading the current generation after a producer commits.

With issued identities required, Authenticate refuses a fresh identity from another profile
lineage onto a channel whose device enrolment is not checked out and whose identity is live
(`ErrChannelRebindRefused`) and revokes exactly that refused identity. A replacement-signer or re-enrolment fixture must CheckOut first,
apply the Owner release effect (`releaseChannelForReenrolment`), or seed a same-lineage
successor (`issuedSuccessorTransport`); a second unrelated issued signer no longer replaces one.

Ordinary Authenticate clears queues and their cascading command-result history. A same-phone
re-enrolment proof must distinguish that existing behavior from preserved device/enrolment
identity, issued-rights archives, DDM reports and inventory facts. Capture adds no reset or
deletion, and source qualification alone never authorizes a live profile removal or capture.

Current-observation fixtures must seed a synthetic authentication generation before status
ingestion. Modern-reader fixtures need the generation schema columns even when no DDM rows
exist. Historical migration tests first assert their exact immutable schema, then apply the
current forward chain before invoking current generated queries; never redefine the old
snapshot to fit the new reader. Signed User Enrollment device-channel fixtures send
`EnrollmentID`; changing only the stored enrolment type while still sending `UDID` is a
contradictory channel and must fail the locked signer check.

`mdm_enrolments.ade` is a database projection of the ADE bridge ledger (fragment 1033): a definer
trigger sets it when a bridge activates in the device's current authentication generation, and any
generation rotation clears it for the channel. The application role cannot INSERT or UPDATE it. A
migration-pool `ade=true` seed is a synthetic consumer state and is cleared by the next Authenticate.
Fragment 1034 clears it without a new Authenticate when an active bridge's ADE evidence no longer
stands: at commit of a sync or assignment write, if the device projection no longer shows the intended
profile assigned or pushed, or a new observation or SUCCESS receipt for that serial contradicts it; and
when the instance ADE token row no longer matches the bridge provenance. Fragment 1035 exempts a
renewal: a token row update that keeps the secret reference, `server_uuid` and a non-NULL `org_id`
(Apple AccountDetail `org_id`, the organisation's customer ID; not `account_hint`, which is the
downloading admin) clears only bridges admitted under another server or reference, so the bit survives
the new credential version every import mints and a renewal by another admin. Any other change of the
row clears every active bridge, and the trigger fires on an `org_id` change alone; a NULL `org_id`
(pre-066 row, or a response without it) never counts as a renewal. Fixtures that need a clearing token
write import as another organisation (`reimportAs`, `otherAccount`); a plain `reimport` is a renewal
and keeps the bit. The import's account-hint acknowledgment
(`AcknowledgeAccountHintChange`, onboarding `accountHintChanged`) follows the same key: a new admin
under the same `server_uuid` and non-empty `org_id` needs none; any other hint change still does
(`accountHintNeedsAcknowledgment`). Only enrolments of an active
bridge are touched; an `ade=true` seed with no bridge is unaffected.
Those clears update enrolment rows while their writer holds the ADE locks, so the lock order is fixed:
a check-in, SCEP issuance or profile reservation that may read bridge assignment takes
`adesync.HoldBridgeAssignmentFence` (sync-state row FOR SHARE) before its channel, lineage and
enrolment prefix, and every ADE token writer runs `lockADEEligibilityEnrolments` (wait) before
`CompareResources` and again with NOWAIT just before the token row write. Sync and assignment store
transactions open at explicit READ COMMITTED. A new token writer or bridge caller that skips these
reopens a 40P01 with re-enrolment (`TestADEReenrolAuthenticateAgainst*LockOrder`).
Row locks queue unfairly (a FOR SHARE overtakes a waiting FOR UPDATE), so the fence and every sync,
assignment and receipt writer first take the per-server advisory gate in `adesync/sync_state_gate.go`
(shared for the fence, exclusive for writers), always as the transaction's first lock. A writer that
skips it lets overlapping check-ins starve sync (`TestSyncStateWritersAreNotStarvedByFenceReaders`).
Never take the gate after other locks: `ReadBridgeAssignment` takes the row alone because its callers
reach it holding channel, lineage and ADE credential locks, after taking the fence first. Only a
reserved or authenticated bridge's check-in takes the fence; dead bridges are refused without it.
The token writers and credential trigger share the schema-owned eligibility clear set, so a
same-organisation renewal locks only rows it can clear. The waiting observation stays before the
credential prefix; the locked OLD-token recheck uses NOWAIT and refuses newly conflicting rows as
stale. Legacy import also pins READ COMMITTED; see `ade/eligibility_lock.go`.

Typed device facts are versioned and immutable per version (`statusfacts.DefinitionsForVersion`); version 4
adds `passcode.is-compliant` and `passcode.is-present` (iOS 16 and later, booleans). A new typed item is
a new version with its own schema fragment widening `mdm_enrolment_device_facts_projection_version_check`,
never an edit of a retained registry. Version 5 adds the scalar iOS device metadata (identifiers,
model, OS family and marketing name, enhanced logging, Return to Service, Shared iPad). The iOS
subscription (`iosStatusSubscriptionRegistry`, `internal/mdm/declarative/status_registry.go`) is
generated from the pinned Apple schema: every status item available on iOS except Apple's `test.*`
items and the named exclusions (the error envelope, the two protocol channel items, and the push and
AppleCare tokens, which are credentials). Never name that file `*_ios.go`: Go reads the suffix as a
GOOS build constraint and silently drops it. The target must carry the derived `ios` platform.
Installed apps of supervised and device-enrolled Macs, iPhones and iPads come from a daily
InstalledApplicationList sweep in the MDM maintenance runner, stored as one versioned envelope fact
(`inventory.InstalledApplicationsPath`; a Mac stores one fact per app field); its cadence, TTL and sweep
batch are `internal/mdm/inventory/inventory-limits.v1.json` only. No inventory list has an item or fact cap.
The one abuse guard is `replyBytes` on a command reply (recorded as a failed command when over it, refused
unread over `replyReadBytes`); `deviceReadBytes` bounds what one device read returns. The envelope is
excluded from the device read's raw inventory list, which has its own budget apart from the 1 MiB
per-channel declarative one. Dynamic groups (`ddm.passcode.is-compliant`) evaluate only managed endpoints, and an
iPhone is not one, so the predicate vocabulary accepts the fact while no phone is yet selectable by it.

## Console e2e shell readiness

`#console-content` mounts only after the bundle runs and `/api/v1/session` answers, so a stalled
CI host (route handlers run in the Playwright worker process) can delay it past a 5 s expect
window. `waitForConsoleRoute` waits through `waitForConsoleShell` (`web/e2e/fixtures/console-shell.ts`),
bounded by 60% of the running test's own timeout, and names a refused session or a crashed page
at once. A delayed session route isolates that wait; CDP CPU throttling does not, because
`page.goto` absorbs bundle execution.

Every console spec imports `test` and `expect` from `web/e2e/fixtures/console-test.ts`, never from
`@playwright/test` (`web/test/e2e-console-navigation.test.mjs` enforces it). Its `page` calls
`waitForConsoleShell` after each `goto`, `reload`, `goBack` and `goForward` on the fixture's
`http://127.0.0.1` origin or `http://localhost` at that same fixture port, so
a spec that navigates and asserts directly needs no wait of its own. Other hosts, ports and schemes
are not fixture-owned. A navigation that must not reach the shell (a refused session, sign-in) uses
`gotoWithoutShell(page, url)`. A failed wait reports the
requests still pending, the requests that failed and the console errors, beside the session status.

A shell that never mounts, with an empty `.console-application` and no session request, usually
means a bundle script lost to `net::ERR_NETWORK_CHANGED`; the failure's `Network evidence` line shows
it. Chromium aborts in-flight requests, loopback included, whenever the host's network interfaces
change, and on the shared CI host network another run's container starting or stopping does that.
When it names that cause the fixture reloads the page, up to three times within the test's budget,
records each reload as a `console-boot-network-change` annotation and prints one
`console-boot-network-change` line to the run's output, so a rescued run can be told from a clean
one. Any other failure is reported, never retried. A spec that reads route-handler state straight
after a UI assertion can race the same host: poll that state with `expect.poll`.
Never run two Playwright invocations in one worktree at once: each rebuilds `internal/webui/dist`
under the other's server.

The isolated ADE browser harness (`web/src/features/fleet/ade-browser.test.mjs`, run by `test-web`, not
Playwright e2e) has the same shape through `web/src/features/fleet/ade-browser-harness.mjs`: its
navigation link renders only after the fixture's whole Vite module graph loads. A CI host can fail
in-flight module requests (`net::ERR_NETWORK_CHANGED` seen on a CI host); that is final for the document,
raises no page error and left a click waiting its 30 s. `loadFixture` therefore waits for the link
against the test's own remaining time and reloads on a failed module request, and it names the failed
requests when it gives up. Induce the fault with `page.route('**/*.svg?import', route => route.abort('failed'))`
on the first load; a delayed fixture module does not reproduce it (`page.goto` absorbs that).

## Console smoke in CI

Every pull request and main push runs the smoke. It navigates through sign-in, the shell, the device
list and one record. It does not prove other browser flows. Keep the steps in the local
`.github/actions/console-browser-tests` action. The caller must check out the source before calling it.
Failure artifacts belong to that run and attempt. The CI dispatch input `force_playwright_failure`
exercises that evidence path; a rerun does not deliberately fail again. For repins, follow the
protocol-pin instructions in `AGENTS.md`.

`ci-success` requires the smoke, not the Go nightly. A failed or cancelled Go leg rewrites the one
open "Nightly full suite failed" issue with the run link, creating it if none is open. Only the exact
main ref can write it, and a green night does not close it. Keep the report separate from test code:
it needs issue-write permission but no checkout. The recipe and workflow guards live in
`internal/gaterecipe`.

## FileVault generated editor metadata

The FileVault editor descriptor and browser fixture are generated from the pinned Apple schema,
limited to the existing four editable fields. The browser consumes server-resolved availability;
saved unavailable values stay visible and block save. Do not replace the descriptor with a
support-only response or discard its body. Instance custody policy deliberately keeps the existing
next-login bypass default of zero and suppresses local recovery-key display, overriding Apple's
optional defaults; reopening a non-enforce document must restore those defaults before enforcement.
Certificate material, UUIDs, mode semantics and default-off escrow routing keep their existing
authority boundaries.

Public layer source discovery takes the exact immutable assignment revision and profile tuple,
then requires every matching historical document role to agree on public certificate UUID, DER and
key identity. Equivalent duplicate history is valid; missing or conflicting mappings refuse.
Discovery reads no private material, takes no epoch guard and grants no private-key eligibility.
A composer fixture must persist matching document history for its exact returned profile; bypassing
that history is not a legitimate source binding or full editor-save proof. Large-history throughput
is not qualified by the focused identity tests.

## Customer mirror materialiser custody

`brewmdm-mirror` is a customer-side directory publisher, not an OCI registry
upload client. It consumes one lease-bound job, downloads and hashes the admitted
object, publishes without overwrite, verifies the exact served HTTPS URL, then
submits metadata only. The customer owns both directory and static HTTPS service;
the service must deny hidden paths and directory listing, including staging.
Artifact byte and execution budgets are mandatory local operator settings, not
new protocol numeric limits. The coordination job digest is an authenticated
opaque identity because existing response timestamps omit subsecond precision.
Process/TLS fixtures exercise production routes with a fixture coordination
service; they do not establish Postgres credential authority or live registry
compatibility. Keep those proof boundaries explicit.

## Profile mutation authority and target ordering

Profile-layer adapters and direct profile-store mutations acquire fresh session
capability authority before target scope, matching enrolment retirement. Keep
actual database-time authority checks after target waits. Adapter-enabled removal
can commit an adapter transaction before entering the historical direct-owned
fallback; that fallback must acquire its own authority-before-target prefix.

## Unwired transaction custody primitive

The envelope resource entry and transaction-bound email cipher are resource and
cryptographic primitives only. They grant no actor, active-email or target
authority and have no production wrapper caller. Keep the legacy pool-backed
email opener out of future held-resource closures; its transaction argument does
not prevent a second pool acquisition. Production wiring still requires the
reviewed admission, savepoint, observer, SHARE/FK and all-writer closure work.

Closed `SealOIDCDisplay` / `OpenOIDCDisplay` operations are available, but no OIDC profile
acquisition, storage or Access projection calls them. They authenticate supplied identity context,
not actor or row-selection authority. Access `email` and `displayName` retain their existing
meaning; future SSO presentation must use distinct identity-indexed display-only provenance,
not an unlabelled fallback into authority, confirmation or recovery fields.

## Migration retention boundary clocks

Retention-boundary fixtures construct received and expiry timestamps from one
statement-stable database observation. Two independent clock reads can make an
exact upper-bound insertion exceed the unchanged CHECK by a microsecond. Keep
the historical migration, numeric bounds, negative cases, custody and ledger
assertions unchanged when correcting the fixture clock.

## Brewfile integration and contribution qualification

Brewfile integration fixtures load the complete canonical schema. Legacy publication cutover is
an explicit prospective review bound to source, configuration, publication and selector; missing
historical mode is not backfilled. Saved creation and revision drafts remain independent. Fixed
dialog backdrops need the existing overlay stacking level above sticky table headers; a missing
application root after a module `ERR_NETWORK_CHANGED` is a different failure, not an overlay or
locator defect.

Ownership reads need both ownership tables and their fleet-apply/token dependencies; a numeric
fragment subset can fail before the behavior assertion. Different Brewfiles at
the same selector compose their published declarations. Publishing another one
does not erase the declarations of the earlier one. Unpublished draft edits do
not change qualified contribution custody.

## SCIM singleton issuer fixtures

OIDC connections have a boolean singleton primary key with CHECK(true). Do not
weaken it or seed two connections to test subject ambiguity. The supported
ambiguous state is a retained historical issuer identity and a current issuer
identity sharing a subject on the same connection. SCIM correlation must bind
both the singleton connection id and its configured issuer.

## SCIM audit trigger custody

`audit_events_scim_role` checks roles against the state at the time of a new
append, not against historical state. In a controlled, transactional table
rebuild, copy retained rows unchanged into the isolated replacement with the
row constraints intact. Attach and enable the role trigger before the
replacement is exposed to writers or the migration commits. Prove both that
history was preserved and that new appends still pass through the trigger.
Never disable the trigger on the table serving writers or leave it disabled
after a rebuild.
