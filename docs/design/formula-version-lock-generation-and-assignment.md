# Formula version-lock generation and assignment (slice 2 of #302)

Status: earlier design for slice 2 of #302 (BMC-0142, formula-version lock generation, assignment
and conservative drift). The version locks that shipped use different routes and storage. The running
service's OpenAPI document is the authority.

Slice 1 (#1383) made the drift read compare each endpoint's current inventory with its latest
assignment. When this was written, nothing could create that assignment on a real instance: `Service.Generate` and
`Service.Assign` in `internal/versionlock/service.go` have no caller outside tests, the mounted
routes in `internal/httpapi/version_lock_routes.go` are three reads, and nothing derives a manifest
from a Brewfile and a snapshot. This page freezes where formula coordinates come from, what the
Owner submits, how an assignment reaches each endpoint's signed effective policy and how drift
treats a replaced, stale or cleared assignment.

The product boundary in [Fleet version locking](../fleet-version-locking.md) still holds: the
manifest is advisory desired state, the control plane never holds bottle bytes, and enforcement is
#303 (BMC-0161).

## Acceptance criteria this slice closes

From the issue body, slice 2:

| AC | Text | Where this page answers it |
| --- | --- | --- |
| AC6 | Generation is deterministic and fail closed for source-digest mismatches, unresolved identities, casks, source builds, unsupported platforms and incomplete dependency closure; missing verified artifacts are not a generation input | [Generation](#generation), [Refusal reasons](#refusal-reasons) |
| AC7 | Per-endpoint signed effective policy selects exactly one manifest and snapshot for an assignment lifetime and never exposes bottle bytes from the control plane | [Assignment](#assignment), [Issuance](#issuance-into-the-signed-effective-policy) |
| AC8 | Real PostgreSQL and authenticated HTTP tests prove assignment, stale/replaced manifest handling and conservative drift | [Failure and drift semantics](#failure-and-drift-semantics), [Tests per AC](#tests-per-ac) |

Slice 3 (promotion diff, AC9) and slice 4 (live populated proof and security review, AC10 and
AC11) stay out. This slice leaves one seam for slice 3, named under [Assignment](#assignment).

## What exists and what is wrong with it

- The manifest type, its canonical encoding and digest are in `internal/versionlock/contract.go`.
  `validateManifest` already refuses an empty closure, a dependency outside the closure, a platform
  other than macOS arm64 or x86_64, and a formula without exactly one bottle per declared platform.
  Those structural checks stay; generation adds the semantic ones.
- `version_lock_manifests.snapshot_id` (`db/schema/000000000164_version_lock_visibility.sql`) is free
  text with no referent. Nothing records what a snapshot is or that anyone verified it.
- `version_lock_assignments` is keyed `(endpoint_id, effective_revision)`, and issuance
  (`selectedVersionLockAssignment` in `internal/policy/effective_signing.go`) looks for a row at
  exactly the next revision. So an assignment lives for one effective revision: the next policy
  activation issues a revision with no row and the lock silently disappears. Nothing reissues a
  bundle when a row is added, so a row also has no effect until some unrelated activation.
- The `signed_assignment` column holds a caller-built Ed25519 envelope whose key has no registered
  authority. Issuance already refuses to trust it (the comment in `selectedVersionLockAssignment`
  says so), but the Assignments read still decodes it and fails the whole read if it does not.
- The Assignments read takes its applied time from `version_lock_application_receipts`, the
  unsigned legacy table, not from `version_lock_signed_application_receipts` (fragment 172), which
  is the only table the agent route writes.
- The Drift and Assignments reads take the latest assignment row per endpoint. Once a lock is
  cleared or the endpoint moves to a revision without one, they would keep comparing against the
  old manifest.

## Decisions

Each open product choice is settled by established MDM practice, as AGENTS.md requires. Each is
reversible by a later reviewed change.

| # | Decision | Reason |
| --- | --- | --- |
| D1 | The snapshot is a set of Homebrew's own JWS-signed API documents, one per selected bottle tag, verified against the pinned upstream key. Formula versions, revisions, dependencies, bottle tags and bottle SHA-256 values come only from the verified payload. | Homebrew signs its default API files and verifies them before use ([Homebrew security and supply chain](https://docs.brew.sh/Homebrew-Security-and-Supply-Chain)). The same signed documents are the content authority of the [offline mirror bundle](../offline-mirror-bundle.md) (its D2 and D9), so one verified capture means the same thing to both features. Owner-typed coordinates would be unattested desired state. |
| D2 | The verifier and the pinned key are one shared primitive, consumed by version locks and by the offline bundle's authoring step. The key lives where the offline bundle's D1 puts it, the protocol repository, and this slice consumes that cut; it never adds a second copy. | One key in two places drifts. The protocol repository owns that cut, so until it lands the snapshot route stays unbuilt (see [Build order](#build-order)). |
| D3 | Submitting a snapshot is promoting it: the control plane verifies it, stores the derived formula records and the document digests, and records the Owner and time in one audited transaction. There is no separate draft state. | A snapshot is inert: no endpoint sees it until a manifest built from it is assigned. A two-step stage-then-promote adds a state nobody can act on. |
| D4 | The control plane keeps the derived formula records of a promoted snapshot (identity, version, revision, runtime dependencies, requirements, bounded `uses_from_macos` entries, bottle tag and SHA-256 per cell, aliases, old names, disable and deprecate dates), not the signed document bytes. | Several Brewfiles can then be generated against one snapshot, and slice 3 can diff two manifests without the customer re-uploading. The custody rule is about artifact bytes and upstream documents; derived metadata is already held elsewhere (the embedded availability index). This diverges on purpose from the offline bundle's D9, which keeps only digests, the derived plan and a version index: the bundle authors one closure per capture, while a version-lock snapshot feeds many generations. Neither keeps document bytes. |
| D5 | An assignment targets a selector with the policy selector's own model and precedence: device, then group (membership pinned at a group revision, with a priority), then fleet. As with policy, a group has one current assignment, the latest; assigning it again at a newer group revision supersedes the old one. A tie between two groups at the same top priority resolves to no lock for that endpoint and is shown as a conflict. Clearing a selector removes its assignment, so its endpoints fall back to the next level; excluding endpoints from an inherited lock is not in this slice. | Established MDM practice assigns version pins to the same targets as the software policy, with one deterministic precedence. Reusing `selectPolicyBaseline`'s rule means an Owner learns one model. A policy tie makes the whole policy unavailable today; a lock tie must not, because the lock is advisory and must never take package policy away. |
| D6 | The assignment is its own immutable, audited record, separate from the per-revision row written when a bundle is signed. Every effective revision issued while the assignment resolves for an endpoint carries the same manifest, snapshot and `issuedAt`. | This is the "assignment lifetime" of AC7: it starts with the first revision that carries the assignment and ends with the first that carries another or none. Using the assignment's own time as `issuedAt` lets an agent and a reader tell a re-signed revision of one assignment from a new assignment. |
| D7 | Changing an assignment reissues the signed effective policy, in the same transaction, for every active endpoint whose resolved lock changes. | Today an assignment row has no effect until an unrelated policy activation. MDM servers push a changed configuration when its assignment changes; an Owner who assigns a lock expects endpoints to receive it on their next fetch. |
| D8 | Assignment refuses a manifest whose Brewfile source has changed since generation (`stale-source`). An assignment already in place stays in place after a Brewfile edit and is shown as stale; drift still compares against it. | The signed assignment is the desired state the endpoint was told. Silently dropping a lock because someone edited the package list would hide drift. Refusing a new stale assignment stops an Owner locking to a list that no longer exists. |
| D9 | A lock is issued only to an endpoint whose agent has advertised `version-locking-visibility/v1` in its authenticated session's reader capabilities. Every other endpoint the assignment resolves for receives its ordinary v2 policy, with its package policy and no lock, and is shown as `awaiting-agent-capability`. | Established MDM practice sends a declaration only to a client that reports support for it and shows the rest as unsupported, rather than sending something the client cannot read. The protocol already frames the v3 assignment this way: it names a `requiredConsumerCapability`, and the v3 codec refuses an assignment for a consumer without it. Without a gate the lock would take package policy away from an older agent: the macOS agent throws on a v3 decode failure before it sends either receipt, so a v2-only agent sends nothing and silently stays on its last accepted policy, missing every later package change while the lock resolves. That breaks D5. [Capability gate](#capability-gate) has the evidence and the dependency this creates. |
| D10 | Generation is idempotent on its inputs: Brewfile id and configuration revision, Brewfile source digest, snapshot id, the selected cells and the generator version. A repeat returns the stored manifest unchanged. The closure (snapshot, platforms, formulae) is a pure function of those inputs. | `manifestId` and `createdAt` are part of the frozen manifest and differ per call, so byte determinism across calls comes from returning the stored manifest, and determinism of content from the pure generator. |
| D11 | A Brewfile `brew` line carrying any option (anything after the quoted name) is refused. This needs a parser change, inside this slice: `brewfile.Entry` gains a marker that its line carried options, set by `Parse`, and policy compilation ignores it. | `internal/brewfile` parses and then drops options (`Entry` holds only kind, value and line), so a `build-from-source` or `HEAD` argument is invisible to policy and to the generator. The parser is shared with policy compilation (`CompilePublishedTx`), so the change must leave compiled policy byte-identical, and a test proves it. Refusing every option is the only conservative reading; admitting a closed set of harmless options can come later. |
| D12 | An alias or old name resolves only when the verified snapshot maps it to exactly one formula; the manifest records the canonical identity and the generation report shows the mapping. Anything else is `unresolved-identity` or `ambiguous-identity`. | Homebrew itself installs by alias and old name, so refusing them would make ordinary Brewfiles unusable; an ambiguous or absent mapping is exactly the unresolved identity AC6 names. |
| D13 | The write routes reject `Idempotency-Key`. Snapshot submission is idempotent by content digest, generation by D10, and assignment by compare-and-set on the selector's revision. | The owner endpoint-update routes already reject the header. Natural idempotency needs no receipts table, and a retry after a lost response returns the stored result. |
| D14 | Snapshot promotion needs `brewfiles.manage` and a fresh session, as Brewfile activation does. Generation needs `brewfiles.manage` and a general session, not a fresh one. Assignment and clearing need `policy.activate` through `lockSessionOwnerAuthority`, the authority half policy activation uses (an active Owner, a native credential and a fresh session). Every new write refuses an agent-grant session. Reads stay `fleet.read`. | Promotion admits the attested coordinates that later reach signed policy, so it gets the re-authentication activation gets. Generation changes nothing an endpoint sees, like a Brewfile edit. Assignment re-signs effective policy, which is what `policy.activate` guards. Agent grants record each use against a capability (`api_agent_brewfile_creations` for Brewfiles); extending that ledger to version-lock writes is its own decision, so this slice refuses them. Both capabilities are Owner-only in `internal/authz/authz.go`, so no role holds one without the other. |
| D15 | A snapshot cell is macOS on arm64 only. `validateManifest` still admits x86_64, but generation and promotion refuse any other cell as `unsupported-platform`. | It is the offline bundle's D10 cell, the only one with a client fixture (its T1). An x86_64 cell needs its own T1 fixture first, then a reviewed change here. |
| D16 | Every date and release judgement in generation uses the payload's own `metadata.generated_at` and the cell's bottle tag, never the wall clock or anything about an endpoint. | D10 makes generation a pure function of its inputs. The console shows the payload's generation time beside the snapshot, so the Owner sees how old each judgement is. |

## Snapshot

### What the Owner submits

One request per snapshot: for each cell, `{os, architecture, bottleTag}` (macOS arm64 only, D15) and
the exact bytes of the signed per-bottle-tag API document the current client fetches for that tag,
base64url encoded. The offline bundle names that document (`internal/packages.<bottleTag>.jws.json`); its test T1 fixes the
client profile and so the exact document list, and this slice uses the same list. The control plane
never fetches upstream: on an isolated network the documents come from the offline bundle's capture
step, and on a connected one the Owner downloads them.

### Verification

In order, stopping at the first failure, before anything is written:

1. Decode the request strictly (unknown members, duplicates and non-canonical base64url refused) and
   check every size against the limits file below.
2. Each cell is macOS (`os` `macos`), architecture `arm64` (D15), and a bottle tag equal to the
   document's own `metadata.bottle_tag`. Linux tags, x86_64 and duplicate cells are refused
   (`unsupported-platform`).
3. Verify each document's JWS with the pinned key, over the exact submitted bytes. The serialisation
   and algorithm are whatever the protocol cut and T1 fix; this page does not restate them.
4. Decode the verified payload only, with the closed decoder in [Payload decoding](#payload-decoding).
   An unknown member wherever the decoder is closed refuses the whole snapshot
   (`unsupported-client-profile`), because it means the client profile changed. A formula record whose
   members are all known but whose values break a rule there is stored as unusable, not guessed.
5. The tap commit is the payload's `formula_tap_git_head`, the `homebrew/core` commit it was
   generated from. Every document in the set must name the same 40-character lowercase commit, the
   form the protocol manifest freezes; otherwise `tap-commit-unresolved`.

The snapshot id is the lowercase hexadecimal SHA-256 of the canonical list of
`{bottleTag, documentSha256}` sorted by bottle tag. Submitting the same documents again returns the
stored snapshot. Nothing about the documents' age decides promotion; the console shows the tap
commit and the payload's own generation time so the Owner can judge it. Refusing an older snapshot
by version index (the offline bundle's D9) is not needed here, because a lock to older versions is a
legitimate advisory choice, and slice 3's diff will show it.

### Payload decoding

The per-bottle-tag document is not the public formula JSON. The JWS is `{payload, signatures}` with
the payload as a JSON string, and each formula record in it is Homebrew's `FormulaStruct#serialize`
for that tag (`Library/Homebrew/api/formula_struct.rb` and
`Library/Homebrew/api/formula/formula_struct_generator.rb`, read on Homebrew `main` at `754c632`).
That serialisation changes the encoding in three ways a reader has to know:

- `Utils.deep_compact_blank` runs with its defaults (`compact_zero: true`, `compact_false: true`), so a
  member whose value is zero, false, empty or null is omitted, not written.
- `Utils.deep_stringify_symbols` writes every Ruby symbol as a string with a leading `:` (`":build"`,
  `":macos"`) and escapes a real string that starts with `:` or `\` with a leading `\`.
- Requirements have no member of their own: `FormulaStructGenerator` folds them into
  `stable_dependencies` beside formula names, as `":name"` or `{":name": [arguments]}`, and precomputes
  `incompatible` for the document's bottle tag.

A measurement of the live `arm64_sequoia` document (fetched 2026-11-26: 8,741 formulae,
`generated_at` the same day) shows why both a literal and a lenient reading fail: 7,433 records omit
`revision`, 442 carry a requirement inside `stable_dependencies`, and 372 carry `disable_args` dated
after `generated_at`. A literal reader finds most records incomplete; a lenient one would read an
upstream member rename as "no dependencies" and accept an incomplete closure.

The decoder is closed and pinned to the T1 client profile:

- The payload's members are exactly `formulae`, `casks`, `formula_aliases`, `formula_renames`,
  `formula_tap_migrations`, `formula_tap_git_head`, `cask_renames`, `cask_tap_migrations`,
  `cask_tap_git_head` and `metadata` (`homebrew_version`, `bottle_tag`, `generated_at`). Cask members
  are checked for shape only.
- A formula record's member names come from a closed list: the `FormulaStruct` props at the T1
  Homebrew version plus the `bottle_*` members `serialize_bottle` writes (40 names appear in the
  measured document). An unknown name refuses the snapshot. Members the generator does not use are
  checked for JSON type only.
- The members the generator reads, and what an omitted one means:

| Member | Omitted means | Used for |
| --- | --- | --- |
| `stable_version` | never omitted; a record without it is unusable | manifest version |
| `revision` | 0 | manifest revision |
| `stable_dependencies` | no dependencies and no requirements | closure and requirements |
| `stable_uses_from_macos` | none | bounded entries ([Closure](#closure)) |
| `bottle_checksum` | no bottle for this tag | bottle SHA-256 |
| `bottle_tag` | the document's own tag | bottle tag, when Homebrew falls back to `all` or an older release |
| `incompatible` | false | Homebrew's own platform verdict for this tag |
| `disable_args`, `deprecate_args` | not disabled, not deprecated | their `:date`, judged against `generated_at` (D16, the dates rule below) |
| `aliases`, `oldnames` | none | generation report only |

- Element vocabularies are closed too. A `stable_dependencies` element is a formula name string, a
  `{name: tag}` or `{name: [tags]}` object with tags from `:build`, `:test`, `:recommended`,
  `:optional` and `:no_linkage`, or a requirement `":name"` or `{":name": [arguments]}` whose name is
  one of Homebrew's `API_SUPPORTED_REQUIREMENTS` (`:arch`, `:linux`, `:macos`, `:maximum_macos`,
  `:xcode`). A requirement's arguments are a release name for `:macos` and `:maximum_macos`, `:arm64`
  or `:x86_64` for `:arch`, or a dotted version string for `:xcode`, plus the contexts `:build` and
  `:test`. A `:since` bound and a release argument name a release in the generator's release table:
  the macOS release names Homebrew's `MacOSVersion::SYMBOLS` holds at the T1 version, in order.
  A `stable_uses_from_macos` element is an array in one of four shapes, because `FormulaStruct`
  writes each as a `[first, last]` pair and `deep_compact_blank` drops an empty `last`:
  `["name"]`, `[{"name": tag}]`, `["name", {":since": release}]` and
  `[{"name": tag, ":since": release}]`. A tag is one dependency tag from the list above, or a list
  of them, and `:since` is the only bound key. The measured document holds 1,939, 843, 105 and 21
  elements of these shapes and no other; a bare string, another bound key or a third array member is
  not admitted. Anything else makes the record unusable. Changing the table or the member list changes the
  generator version.
- Dates. `metadata.generated_at` is an integer Unix time in seconds, which is how Homebrew reads it
  (`api.rb` treats it as an `Integer`; the measured value is one). Any other type refuses the
  snapshot. A `:date` is a `YYYY-MM-DD` string, as all 528 measured `disable_args` dates are; any
  other form makes the record unusable. Every date judgement compares that calendar date with the UTC
  calendar date of `generated_at`, and "on or before" includes the same day. Homebrew disables a
  formula unless its date is after today (`set_disable` in `Library/Homebrew/deprecate_disable/dsl.rb`)
  and uses the local date; the generator uses UTC so its verdict does not depend on the server's
  zone. A `disable_args` without a `:date` counts as disabled: Homebrew's `disable!` requires a date
  at the T1 version, no measured record lacks one, and reading one as disabled fails closed.
- Alias and old-name resolution (D12) uses the top-level `formula_aliases` and `formula_renames` maps,
  which are what Homebrew itself resolves through. A name listed in `formula_tap_migrations` is
  `unresolved-identity`, with the migration shown.

### Limits

A new `api/version-lock-limits.v1.json` holds every numeric bound: request bytes, cells per
snapshot, document bytes, formula records per document, closure formulae, dependencies per formula,
refusals reported per generation, and page items for the new reads. The build sets each value from
the T1 document measured at build time, rounded up to the next power of two and then doubled for
upstream growth, and states the measurement in its pull request. No bound lives in Go.

## Generation

### Inputs

`{brewfileId, expectedConfigurationRevision, snapshotId, cells}`, where `cells` is a non-empty subset
of the snapshot's cells. The generator reads the Brewfile's current preserved source under
`FOR SHARE` and refuses with `stale-configuration` (409) when its configuration revision is not the
expected one. Generation does not require the Brewfile to be published: a manifest changes nothing
until it is assigned.

### Closure

1. Parse the source with `internal/brewfile`. `tap` lines contribute nothing. Each `cask` line is
   `cask-entry`. Each `brew` line with an option is `entry-options` (D11). A tap-qualified formula
   outside `homebrew/core` is `third-party-tap`, because the signed API covers `homebrew/core` only.
2. Resolve each root name against the snapshot: exact name, then a unique alias or old name (D12).
3. Walk runtime dependencies from `stable_dependencies` ([Payload decoding](#payload-decoding)).
   Recommended and `:no_linkage` dependencies count, because Homebrew installs them by default.
   Homebrew prunes build and test dependencies when it pours a bottle
   (`FormulaInstaller#expand_dependencies_for_formula_once`), and optional ones are off by default,
   so those are left out. A `uses_from_macos` entry with no bound is provided by macOS and ignored.
   One bounded by `since` is judged against the cell (D16): when the release of the cell's bottle tag is at or after
   `since`, macOS provides it and it is ignored; before it, the entry is a dependency of its stated
   type (runtime when it has no tag). A dependency name absent from the snapshot is `missing-dependency`.
4. Every closure formula must, for every selected cell:
   - not be disabled. `disable_args` dated on or before `generated_at` is `disabled-formula`. A later
     date is admitted and reported as deprecated with its disable date, which is how Homebrew treats
     it (`Formula.disable!`: "If the date has not yet passed ... the formula will be deprecated").
     `deprecate_args` dated on or before `generated_at` is admitted and reported. A `disable_args`
     without a `:date` is `disabled-formula`, and a `deprecate_args` without one is reported as
     deprecated;
   - not be marked `incompatible` by Homebrew for this tag, and pass the generator's own evaluation
     of its runtime `:arch`, `:linux`, `:macos` and `:maximum_macos` requirements against the cell
     (`platform-incompatible`). Both checks apply and either one refuses, so a disagreement fails
     closed;
   - carry no runtime `:xcode` requirement (`unsupported-requirement`: whether Xcode is installed is a
     fact about the endpoint that no snapshot holds). Any requirement with a `:build` or `:test`
     context is skipped, because Homebrew prunes it when it pours a bottle
     (`FormulaInstaller#expand_requirements`);
   - have a bottle for that cell (`missing-bottle`: without one Homebrew would build from source).

   Measured on the same `arm64_sequoia` document, the rule this replaces (refuse every requirement and
   every `since` bound) refused the closures of 829 and 909 formulae respectively, `go` and
   `python@3.13` among them. This rule refuses 187, each because a closure member is `incompatible`
   on that tag or needs Xcode at run time.
5. A formula whose dependency set differs between the selected cells is `platform-dependent-closure`.
   The manifest holds one dependency list per formula; the Owner can generate one manifest per cell.
6. Collect every refusal (bounded by the limits file) rather than stopping at the first, so one
   attempt tells the Owner everything to fix. Any refusal means no manifest is written.
7. Build the manifest: identities `homebrew/core/<name>` (the form slice 1's drift read maps),
   generator version `control-plane/version-lock-generator/v1`, the Brewfile source digest, the
   snapshot id and tap commit, the selected platforms and the bottles. Canonicalise with the
   existing `CanonicalManifest` and run `validateManifest` as a final check.

Missing verified artifacts are not an input (AC6): no mirror, materialisation or receipt state is
read.

### Refusal reasons

A closed set, returned as `{identity, reason}` items with 422, except where a status is named:

| Reason | Meaning |
| --- | --- |
| `stale-configuration` (409) | The Brewfile's configuration revision moved since the Owner's read. |
| `source-digest-mismatch` (409) | The stored source does not hash to the stored digest, or changed under the read. |
| `cask-entry` | A `cask` line. Manifests hold formulae only. |
| `entry-options` | A `brew` line with options, a possible source build (D11). |
| `third-party-tap` | A formula outside `homebrew/core`. |
| `unresolved-identity` / `ambiguous-identity` | No formula, or more than one, for the name (D12). |
| `missing-dependency` | A runtime dependency absent from the snapshot: incomplete closure. |
| `disabled-formula` | Homebrew disabled the formula on or before the payload's generation time (D16). |
| `unsupported-requirement` | A runtime requirement no snapshot can decide: `:xcode`. |
| `platform-incompatible` | Homebrew's `incompatible` verdict for the tag, or the generator's own requirement evaluation, refuses the formula on the cell. |
| `missing-bottle` | No bottle for a selected cell: installing would build from source. |
| `platform-dependent-closure` | Dependencies differ between the selected cells. |
| `unsupported-platform` | A requested cell is not in the snapshot or is not macOS arm64 (D15). |
| `no-formulae` | The Brewfile names no formula. |
| `snapshot-record-unusable` | A needed record broke a decoding rule at verification ([Payload decoding](#payload-decoding)). |

## Assignment

An assignment says: endpoints matched by this selector should run this manifest. It is immutable.
Changing what a selector locks to is a new assignment that supersedes the previous one; clearing a
selector is a new assignment with no manifest.

A request is `{selector, manifestDigest | null, expectedSelectorRevision}`, where `selector` is
`{kind: "fleet"}`, `{kind: "group", groupId, groupRevision, priority}` or
`{kind: "device", endpointId}`. `expectedSelectorRevision` is the selector's revision the Owner's read
showed, 0 for a selector never assigned. A selector's revision counts its assignments and clears; it
is unrelated to policy effective revisions. The transaction takes its locks
([Concurrency and lock order](#concurrency-and-lock-order)), then applies these rules in order; the
first that applies decides the response:

1. **Replay.** When the selector's current assignment is the one created at
   `expectedSelectorRevision` plus one, by the same Owner, from a canonical request identical to
   this one, return 200 with that assignment's stored result: its selector revision and the count of
   endpoints its transaction reissued. Identical means the same selector (kind, endpoint or group
   id, group revision and priority) and the same manifest digest, or a clear. The assignment row
   keeps the digest of that canonical request and the reissued count for this rule. Replay comes
   first, so a retry whose first attempt committed gets that result even when the manifest has gone
   stale since.
2. **Moved revision.** 409 `assignment-changed` when the selector is not at
   `expectedSelectorRevision`.
3. **Empty clear.** 409 `nothing-to-clear` for a clear when the selector has no current assignment.
   A clear for which `expectedSelectorRevision` held no manifest has no Brewfile to lock (step 3 of
   the lock order); it always ends at rule 2 or rule 3, writing nothing, because no replayable
   assignment can follow such a revision.
4. **Manifest.** Refuse a manifest without a generation record (legacy manifests are visible but
   never assignable) and a manifest whose Brewfile source digest is no longer current
   (`stale-source`, D8).
5. **Write.** Write the assignment and advance the selector revision. Reissue effective policy for
   every endpoint whose resolved lock changed (see below), record the reissued count on the
   assignment row and write the audit event.

So two identical requests from one Owner racing at one revision give one 201 and one 200 replayed;
the same pair from two Owners, or two requests that differ in any member, give one 201 and one 409.
A transaction aborted by a deadlock, a serialisation failure or a lock timeout is 409
`assignment-conflict` with nothing written
([Concurrency and lock order](#concurrency-and-lock-order)).

Slice 3 will add a required `promotionDiffId` to this request; the request is a closed object, so adding a
member is a deliberate contract change and not something an older console can omit by accident.

## Issuance into the signed effective policy

`selectedVersionLockAssignment` changes from "the row at the next revision" to "resolve now":

1. Resolve the endpoint's lock by D5: the device selector's current assignment; else the current
   assignments of groups whose pinned revision contains the endpoint, highest priority first, with a
   top-priority tie meaning conflict; else the fleet's. A cleared selector has no current assignment,
   so the search falls through it.
2. Apply the capability gate (D9, [Capability gate](#capability-gate)): when the capability set this
   issuance is for lacks `version-locking-visibility/v1`, the result is no lock and the endpoint is
   shown as `awaiting-agent-capability`.
3. If a manifest still resolves, load it, decode it, re-canonicalise and compare the digest (as
   today), and build the protocol assignment with the new effective revision, the manifest digest and
   snapshot id, and `issuedAt` set to the assignment's own time (D6).
4. Write the per-revision row for `(endpoint, effectiveRevision)` with the assignment id and the
   exact canonical assignment bytes placed in the payload, in the same transaction as the bundle.
5. Sign a v3 bundle with the assignment, or a v2 bundle with none. Whichever effective-policy
   version #1087 or a later cut issues, it carries this same resolved value; the resolution is the
   seam, not the transport version.

Every caller of `issueEffectiveBundle` (activation, the agent's policy fetch and the new assignment
reissue) goes through this resolution, so a lock survives every later activation for as long as it
resolves. A device that has no policy yet gets the lock with its first bundle (when its session
carries the capability).

Two things change what an endpoint should carry once it has a bundle. An assignment changes what
resolves (group membership is pinned, and staleness does not change resolution), and the assignment
transaction reissues for it. The fetching session's capability set changes what the gate admits, and
only the fetch sees it. So the fetch path keeps its shortcut of returning the stored current bundle
only when the lock that bundle carries (the per-revision row at its revision, or none) equals what
resolution and the gate give for the fetching session; otherwise it issues a new revision. This is
#1087's rule, that a session never receives a bundle built for another capability set, applied to
this one capability; it needs no new cache column, because the per-revision row already records what
each bundle carries.

The reissue in an assignment transaction visits active endpoints in id order, as activation does,
resolves each, and issues a new bundle on the endpoint's currently selected baseline only when the
resolved and gated manifest differs from the one in the row for its current policy head revision (or
the presence differs). An endpoint with no selected baseline is skipped; it gets the lock on first
issuance. An endpoint whose policy itself is in a group tie is skipped too: `selectPolicyBaseline`
returns `ErrPolicyUnavailable` for that tie today and `publishFleetTx` aborts on it, which here would
let one tied endpoint block every other endpoint's lock. B1 gives the tie its own sentinel error,
which still matches `ErrPolicyUnavailable` under `errors.Is` so every existing caller behaves as
today; the reissue skips an endpoint that returns it, and the console shows that endpoint's policy
conflict. Any other error aborts the assignment.

No bottle bytes are exposed: the manifest type and schema have no byte or URL field, the snapshot
store keeps digests and derived records but not the documents, and no route returns a snapshot
document or a bottle.

### Capability gate

The evidence for D9, read on 2026-11-26:

- The protocol pinned in `go.mod` (prefix `5d115c5d`) gives the v3 assignment a
  `requiredConsumerCapability` of `version-locking-visibility/v1`, and
  `DecodeEffectivePolicyTransportV3` refuses a bundle whose assignment needs a capability the consumer
  lacks (`supportsAssignment` in `go/protocol/effective_policy_v3.go`).
- The same pin's reader capability vocabulary does not contain it. `ReaderCapabilityCandidateV2`
  admits `upgrade-safety-reader/v1` and `version-ceilings-enforcement/v1`
  (`go/deviceauthv2/reader_capability_candidate_v2.go`), and `effective_policy_v4` binds its own
  members to the second. The control plane's CHECK on `reader_capabilities`
  (`db/schema/000000000040_endpoint_device.sql`) admits only `upgrade-safety-reader/v1`, an existing
  mismatch with the V2 candidate that this slice does not change.
- The macOS agent on `main` sends a v1 candidate with no capabilities (`DeviceSessionClient.swift`) and
  decodes v3 (`TolerantEffectivePolicyEnvelope.decodeV3`). In `PolicyRefreshClient.refresh`, a decode
  failure throws `responseRejected` before `manager.accept`, so no acknowledgement and no version-lock
  receipt is sent. Only an agent that decodes the bundle and then has `accept` refuse it sends a
  signed `refused` receipt.

So locks reach a real endpoint only after three changes, in this order:

1. Protocol: add `version-locking-visibility/v1` to the reader capability candidate vocabulary. That is
   the protocol repository's interface; this slice consumes it and never adds it locally.
2. macOS agent: advertise it in the session candidate, which it can do because it already decodes v3.
3. Control plane (B1): widen the CHECK, read the capability set at issuance and apply the gate.

Until the first two land, no real session carries the capability, so B1 issues no lock anywhere and
every endpoint a lock resolves for shows `awaiting-agent-capability`. That is the intended dark
state, the same shape as B2's. B1's tests insert device sessions with the capability directly.

The capability set an issuance is for: at the agent's fetch, the fetching session's; at activation
and at an assignment's reissue, the set of the endpoint's most recently created device session,
active or not, or the empty set when it has none. A wrong guess at reissue costs at most one extra
revision, because the fetch corrects it as described above.

## Data model and migration

One new schema fragment and one migration step, both numbered with the next free ids at landing,
with the usual prior snapshot and digest sidecar. No number is allocated here.

New tables:

- **Snapshots**: id (D1 digest), tap commit, payload generation time, client profile, verified and
  promoted by and at.
- **Snapshot documents**: per snapshot and bottle tag, the cell, document SHA-256 and byte length.
- **Snapshot formulae**: per snapshot, bottle tag and identity, the derived record of D4 as a closed
  canonical JSON object, plus an unusable marker.
- **Generations**: the D10 key (unique), the resulting manifest digest, the report (deprecations,
  alias mappings), actor and time. This is what makes a manifest assignable.
- **Assignments**: id, selector (kind, endpoint, group id, group revision and priority, with the same
  shape check as `policy_scoped_activations`), manifest digest or null for a clear, the selector
  revision it created, the assignment it superseded, the digest of the canonical request and the
  count of endpoints its transaction reissued (both for the replay rule), actor and time. Its
  endpoint column references `managed_endpoints`.
- **Selector heads**: one row per selector key (`fleet`, `group:<id>`, `device:<id>`) with the
  current assignment (null after a clear) and the selector revision: the compare-and-set row.

Changes to existing tables:

- `version_lock_manifests`: no change to stored rows. A manifest is assignable only through a
  generation row, so a legacy manifest with a free-text snapshot id stays readable and is shown as
  legacy.
- `version_lock_assignments` becomes the per-revision issuance record. Add the assignment id and the
  canonical assignment bytes; make `signed_assignment` nullable with a check that a row has exactly
  one of the legacy envelope or the new pair. Primary key and the receipt foreign key from fragment 172
  are unchanged, so receipts keep binding to the exact revision and digest.
- Device sessions and authentication challenges: the new fragment replaces the `reader_capabilities`
  CHECK from fragment 40 so it also admits `version-locking-visibility/v1`, alone or after
  `upgrade-safety-reader/v1` as a sorted set ([Capability gate](#capability-gate)).
- Audit event types `version-lock.snapshot-promoted`, `version-lock.manifest-generated` and
  `version-lock.assignment-changed`, each with a closed data shape, admitted the way the most recent
  fragment that added an audit event type did it.

Legacy rows. `Service.Assign` and `Service.RecordReceipt` in `internal/versionlock/service.go` have
callers only in tests (`internal/versionlock` and `internal/policy` integration tests), so the only
legacy rows that can exist are hand-inserted fixtures. B1
deletes both writers and moves their tests to the new paths; `Service.Generate` is replaced by the
generation path, which writes a manifest and its generation row together. The migration then:

- forbids new legacy rows at the database: it revokes table-wide INSERT on `version_lock_assignments`
  from `brewmdm_app` and grants INSERT on the columns the new shape writes only (fragment 173 uses the
  same column-grant pattern for UPDATE), so an application insert that names `signed_assignment`
  fails with a privilege error, and the exactly-one CHECK refuses a row without the new pair;
- fails with a named error if any legacy row has an effective revision above its endpoint's policy
  head, where an endpoint with no `policy_device_heads` row counts as head 0. Such a row would collide
  with the first new issuance at that revision. Count them before the
  upgrade (none are expected).

Legacy rows at or below the head stay as history and are never resolved. The unsigned
`version_lock_application_receipts` table loses its only writer and stops being read; it is left in
place, because dropping a table is a separate decision.

## Concurrency and lock order

Every write takes its locks in this order and never the reverse. The order extends the one fleet
apply (`lockNamespace` in `internal/fleetconfig/apply.go`, then `publishFleetTx`) and Brewfile
activation (`Service.Activate` in `internal/brewfile/service.go`) already take:

1. **Actor authority.** Assignment calls `lockSessionOwnerAuthority` first, as policy activation does
   (session and user rows `FOR UPDATE`, then the native credential). Snapshot promotion and
   generation take their session check first too (`RequireFreshSessionCapability`, or the same locking
   check without the freshness rule for generation), so the actor foreign keys on their inserts take
   no new lock later. Fleet apply holds its minting user's row `FOR SHARE` from its first step
   (`requireApplyMinter` during token revalidation), before its namespace locks.
2. **Selector group**, group selector only: the `device_groups` row `FOR KEY SHARE`, before any
   Brewfile, as Brewfile activation takes it. Fleet apply takes every group `FOR UPDATE` before any
   Brewfile, so the two meet on the group row and one waits.
3. **Brewfile row `FOR SHARE`.** Generation locks its Brewfile. Assignment locks the Brewfile of the
   manifest it assigns or, for a clear, of the manifest the selector held at
   `expectedSelectorRevision`. That assignment row is immutable, so it is known before any selector
   lock. A clear for which that revision holds no manifest has nothing to lock, skips this step and is
   refused after step 5 ([Assignment](#assignment)), writing nothing. The Brewfile always exists:
   `version_lock_manifests.brewfile_id` references `brewfiles` with no cascade, so fleet apply's
   delete of a Brewfile that has a manifest fails with 23503, which `deleteFailure` in
   `internal/fleetconfig/apply.go` reports as `resource-in-use`, and this slice keeps that key.
   Brewfile publication and fleet apply lock Brewfile rows before `policy_state`, so this matches.
   Fleet apply locks every Brewfile row `FOR UPDATE` (`lockNamespace`) before it locks any endpoint,
   so this lock also keeps an assignment and an apply from both getting past this step at once.
4. **`policy_state` fairness gate and lock** (`internal/policy/state_gate.go`). Every locker takes a
   fixed-key advisory transaction lock (`pg_advisory_xact_lock_shared` for readers,
   `pg_advisory_xact_lock` for writers) immediately before locking `policy_state`, because
   PostgreSQL admits new `FOR SHARE` row locks ahead of a waiting `FOR UPDATE` and would otherwise
   starve writers. One mode per transaction: no transaction takes the shared lock and later
   upgrades to exclusive.
   - **Exclusive (`FOR UPDATE`)**: assignment, policy activation (straight after its authority rows),
     Brewfile publication (after its Brewfile rows in `CompilePublishedTx`), fleet apply (after its
     group and Brewfile rows), key rotation and retirement, first enrolment while the signing epoch
     is still 0, and operation and tap operation creation (`internal/command/store.go`,
     `lockTargetSnapshot` in `internal/tap/store.go`).
   - **Shared (`FOR SHARE`)**: the agent's policy fetch (`Effective` in `internal/policy/effective.go`,
     before its endpoint, key and session rows), trust bootstrap (`internal/policy/bootstrap.go`),
     tap trust report (`internal/policy/tap_trust_report.go`), effective-policy explainer
     (`internal/policy/effective_explainer.go`), enrolment once a signing root exists
     (`internal/policy/enrollment.go`), script work (`internal/scriptwork/service.go`) and
     managed-script ingress (`internal/managedscript/ingest.go`). Readers of `policy_signing_roots`
     take the active or retiring root `FOR SHARE`; `ChangeSigningKey` keeps `FOR UPDATE`.
   Writers and readers therefore serialise on `policy_state` so no reader sees a half-reissued
   fleet, while concurrent device reads run in parallel without queueing behind each other.
5. **The selector head row `FOR UPDATE`**, created first with an insert that ignores a conflict, as
   `EnsurePolicyDeviceHead` does.
6. **Endpoint foreign keys and policy device heads, only after `policy_state`.** The assignment row's endpoint foreign key (device
   selector only) takes `FOR KEY SHARE` on that endpoint. Issuance then takes the policy device heads
   in endpoint id order through `issueEffectiveBundle`, and each bundle and per-revision row insert
   takes a foreign-key `FOR KEY SHARE` on its endpoint row, exactly as activation's issuance does
   today.

No step before `policy_state` locks an endpoint row. The fetch, operation creation and tap operation
creation each take `policy_state` and then the endpoint `FOR UPDATE`, which conflicts with
`FOR KEY SHARE`. So an assignment that held a device selector's endpoint while it waited for
`policy_state` would deadlock with each of them. Step 3 already keeps an assignment and a fleet
apply apart, so such a lock would buy nothing.

Snapshot, document, formula, generation, manifest and assignment rows are insert-only; readers take
no lock on them. Group membership at a pinned revision is immutable.

Three older cycles broke this order; #1417 fixed each by moving `policy_state` earlier on the path
that took an endpoint first, and each has a real-PostgreSQL race test that fails with 40P01 on the
old order:

- **Fleet apply and policy activation.** Activation holds `policy_state` while its issuance takes
  endpoint foreign-key locks (step 6). Fleet apply used to lock static group members' endpoint rows
  `FOR UPDATE` and only then wait for `policy_state`. `lockNamespace` in
  `internal/fleetconfig/apply.go` now takes `policy_state` after the group and Brewfile rows and
  before any endpoint row
  (`TestFleetApplyAndPolicyActivationTakePolicyStateBeforeEndpoints`). An assignment cannot join
  this cycle, because step 3 keeps it and an apply apart.
- **Agent paths that locked the endpoint before `policy_state`.** Tap operation start (`Start` in
  `internal/tap/ingress.go`) locked the target, device key and session, then the endpoint, then
  `policy_state`. The agent catalogue read, self-install preflight and request
  (`internal/catalogue/self_install.go`) locked the endpoint, key and session in
  `resolveAgentSession`, then `policy_state`. Each now takes `policy_state` first, as device
  self-service does (`CreateDeviceSelfService` in `internal/command/device_self_service.go`)
  (`TestTapStartTakesPolicyStateBeforeDeviceRowsAgainstPolicyFetch`,
  `TestAgentCataloguePathsTakePolicyStateBeforeDeviceRowsAgainstPolicyFetch`). An assignment
  would have joined this cycle exactly as activation did, and could not avoid it by locking
  endpoints earlier.
- **Campaign creation.** `create` in `internal/campaign/store.go` inserted
  `operation_campaign_targets`, which takes a foreign-key `FOR KEY SHARE` on each target endpoint,
  and only took `policy_state` when it materialised the first stage. It now takes `policy_state`
  once the targets are resolved and before the first insert, as promotion does
  (`TestCampaignCreationTakesPolicyStateBeforeTargetEndpointsAgainstPolicyFetch`).

Moving `policy_state` first in `resolveAgentSession` met one more path that took a row before it.
Console approval (`ApproveRequest` in `internal/catalogue/postgres_browser_service.go`) locked the
catalogue request row and then `policy_state` (`lockCurrentPolicyBaseline`), while the agent's
`CreateRequest` replay now holds `policy_state` and then locks that same request row. Approval now
takes `policy_state` before the request row
(`TestCatalogueApprovalTakesPolicyStateBeforeRequestRowAgainstAgentReplay`, both directions). Reject
and withdraw lock the request row and never take `policy_state`, so they cannot join this cycle.

An assignment aborted by a deadlock, a serialisation failure or a lock timeout (40P01, 40001, 55P03,
the codes `publishFailure` maps) wrote nothing. It returns 409 `assignment-conflict`, and the Owner
retries at the same `expectedSelectorRevision`.

| Race | Outcome |
| --- | --- |
| Two Owners assign the same selector | The second waits on `policy_state` (step 4), or earlier on the user row (step 1) when both requests come from one Owner. Group `FOR KEY SHARE` and Brewfile `FOR SHARE` do not conflict with each other. It then finds the selector revision moved: 409 `assignment-changed`, or 200 replayed under the rule in [Assignment](#assignment); nothing written. |
| Assignment and fleet apply | Fleet apply takes every group and every Brewfile `FOR UPDATE` before any endpoint or `policy_state`. An assignment holds its group `FOR KEY SHARE` (group selector) and its Brewfile `FOR SHARE` before `policy_state`. Whichever runs second waits at a group or Brewfile row while holding nothing the first needs, so they never cycle. |
| Assignment and Brewfile activation | Both take the group, then the Brewfile, then `policy_state`. They serialise on the Brewfile when it is the same one, otherwise on `policy_state`. |
| Assignment and policy activation | Serialised on `policy_state`. Whichever runs second resolves the other's result, because every issuance resolves at issue time. |
| Assignment and an agent's policy fetch | Serialised on `policy_state` (the assignment takes the exclusive gate and `FOR UPDATE`, the fetch takes the shared gate and `FOR SHARE`, both before any endpoint, key or session row). The fetch returns either the old or the reissued bundle, never a bundle signed against a half-written assignment. |
| Two agent policy fetches | Both take the shared gate, `policy_state` `FOR SHARE` and the signing root `FOR SHARE`, so different endpoints run concurrently. Two fetches for the same endpoint still serialise on its endpoint row and policy device head. |
| Overlapping fetches and a waiting writer | Advisory locks queue in order, so fetches arriving after a waiting writer queue behind its exclusive gate until the writer commits, preventing starvation. |
| Assignment and operation or tap operation creation | Serialised on `policy_state`, which both take before any endpoint row. |
| Assignment and a tap operation start or an agent catalogue call | Serialised on `policy_state`, which those paths now take before any endpoint, key or session row (the second cycle above). |
| Assignment and a Brewfile edit | Serialised on the Brewfile row. If the edit commits first the assignment refuses `stale-source`; if second, the assignment stands and is shown stale. |
| Two identical generations | Both compute; the generation key's unique constraint admits one; the other reads it back and returns it as replayed. |
| Snapshot submitted twice at once | The snapshot id is the primary key; the loser reads the stored row and returns it. |
| A receipt for a revision that a newer assignment superseded | Accepted as today (it names an issued revision and digest) and shown as history of the superseded assignment. |

The reissue writes one bundle per changed endpoint inside the assignment transaction, as activation
already does for all active endpoints. Its cost scales with fleet size in the same way; a fleet
large enough to make that transaction too long is a problem activation already has, and is not
solved here.

## Failure and drift semantics

The rule throughout: an unknown is never counted as compliant, and assignment, delivery, receipt
and drift are separate facts (the issue's AC10).

Per endpoint, the console shows these facts side by side and never folds one into another:

| Fact | Source | Values |
| --- | --- | --- |
| Resolved assignment | Current selector assignments | none, a manifest at a selector, conflict |
| Issued | Per-revision row at the endpoint's current policy head | the manifest and revision signed, or none |
| Delivered | `policy_delivery_records` for that revision | delivered at, or not yet |
| Receipt | Signed receipts for that revision and digest | applied, refused (with reason), failed, or none |
| Capability | The reader capabilities of the endpoint's latest device session ([Capability gate](#capability-gate)) | carries `version-locking-visibility/v1`, or `awaiting-agent-capability` |
| Staleness | Manifest's Brewfile digest against the Brewfile now | current, stale-source, legacy |
| Drift | Slice 1's per-formula comparison | exact, missing, different, unexpected, unproven |

Changes to the slice 1 reads, all inside this slice because they decide what "current" means:

- Drift and Assignments use the per-revision row at the endpoint's current policy head, not the
  latest row. An endpoint whose policy head revision carries no lock has no drift rows and shows "no lock",
  so a cleared or replaced lock is never compared again. Drift compares against what was signed for
  the endpoint, whether or not it has fetched it yet; the Delivered column says which.
- The applied time comes from the signed receipts table, for the policy head revision and digest.
- Legacy rows are reported as legacy and never decoded as an Ed25519 envelope, so one legacy row can
  no longer fail the whole read.

Unchanged from slice 1 and restated because the build must not weaken them: no inventory head means
every formula is `unproven`; an unparseable installed version is `unproven`; no status says ahead or
behind; casks never appear. An endpoint's summary is `exact` only when every row is `exact`; one
`unproven` row makes it `unproven`. An `applied` receipt changes no drift row, and `exact` drift
changes no receipt.

Failures:

- Generation and assignment refusals write nothing and return the reasons above.
- A manifest that fails to decode or re-canonicalise at issuance fails that endpoint's issuance
  closed (`ErrPolicyUnavailable`), as today. It can only happen through corruption, because every
  manifest is validated on insert and rows are immutable; failing open would sign a policy the
  control plane cannot vouch for.
- A conflict (D5) issues policy without a lock and shows the conflict. It never makes the endpoint's
  policy unavailable.
- An endpoint whose agent has not advertised the capability (D9) receives its policy without the
  lock and shows `awaiting-agent-capability`; it is never sent a v3 bundle. An agent that has
  advertised it but still cannot read the bundle sends nothing, because the macOS agent throws on a
  decode failure before either receipt ([Capability gate](#capability-gate)). The console shows a
  delivered revision with no receipt as "delivered, no receipt" and never infers `applied` or
  `refused` from silence. Drift for such an endpoint keeps reporting from inventory, labelled as
  not applied.
- An endpoint whose policy is in a group tie is skipped by the reissue and shows its policy conflict;
  the assignment still commits for every other endpoint.

## API

All under the existing Owner header contracts (CSRF header on every route, GET included). Writes
reject `Idempotency-Key` (D13) and `Content-Encoding`, need `application/json`, and are bounded by
the limits file. Every write refuses an agent-grant session (D14). New routes are added to the route
authority manifest and OpenAPI contribution beside the existing three.

| Route | Capability | Purpose |
| --- | --- | --- |
| `POST /api/v1/version-locks/snapshots` | `brewfiles.manage`, fresh session | Verify and promote a snapshot. 201 committed or 200 replayed with the snapshot summary; 422 with a verification reason. |
| `GET /api/v1/version-locks/snapshots` | `fleet.read` | Snapshot summaries: id, tap commit, cells, payload time, promoted by and at. Never document bytes. |
| `POST /api/v1/version-locks/generations` | `brewfiles.manage` | Generate a manifest (inputs above). 201 or 200 replayed with the manifest digest and report; 422 or 409 with refusals. |
| `POST /api/v1/version-locks/assignments` | `policy.activate`, Owner authority with a fresh session | Assign or clear (body above). 201 with the new selector revision and the count of endpoints reissued, or 200 replayed with the stored revision and count; 409 (`assignment-changed`, `nothing-to-clear`, `stale-source`, `assignment-conflict`) or 422. |
| `GET /api/v1/version-locks/assignments` | `fleet.read` | Changes shape: each selector's current assignment, revision and history, and per-endpoint resolved state with the facts in the table above. |
| `GET /api/v1/version-locks/drift` | `fleet.read` | Unchanged shape; reads the row for the endpoint's policy head revision. |

`GET /api/v1/version-locks` (manifests) gains the generation report and the legacy marker. The
`items` envelope, `Cache-Control: no-store` and the response byte cap stay as they are.

## Console

The Version locks page under Software keeps its three panels and gains:

- a **Snapshots** panel: submit form with one file input per cell, the verification result, and the
  list of promoted snapshots;
- a **Generate** action, also reachable from a Brewfile's detail page so the entry point exists
  where the Owner edits the list: pick the snapshot and cells, see every refusal at once, or the new
  manifest with its deprecation and alias notes;
- an **Assign** dialog from a manifest: selector, priority for a group, the selector's current lock,
  and a confirmation naming how many endpoints will be reissued; a **Clear** action on a selector;
- per-endpoint columns for the facts table, with `awaiting-agent-capability`, "delivered, no
  receipt", `refused`, `conflict`, policy conflict, `stale-source` and `legacy` shown as their own
  states, and the existing sentence that a receipt and drift are separate facts kept.

Reachability is proved by navigating from Software and from a Brewfile, not by opening the page
directly (AGENTS.md, Reachability).

## Tests per AC

Each test names the code it would catch being removed. Real PostgreSQL tests run in
`internal/versionlock` and `internal/policy` with the existing `testdb.Main`; HTTP tests in the
existing version-lock route test files and an owner integration suite.

### AC6 generation

- Pure table test of the generator over a synthetic verified snapshot: one case per refusal reason,
  each asserting the exact reason and identity and that no manifest is returned. Removing any one
  check makes its case produce a manifest and fail.
- Determinism: the same inputs with Brewfile lines, snapshot records and dependency lists shuffled
  give byte-identical closures; two generations through the service with the same key return the
  same manifest id and digest, and a concurrent pair writes one generation row.
- Source custody: a Brewfile edited between read and generation gives `stale-configuration`; a
  stored source that does not hash to its digest gives `source-digest-mismatch`.
- Snapshot verification with a test signing key injected into the verifier: an untouched document
  verifies; one changed payload byte, a wrong key, a duplicate cell, a Linux tag and disagreeing tap
  commits each refuse. A wiring test asserts production uses the protocol-pinned key. Whether a real
  upstream document can be committed as a fixture depends on its size, which T1 measures; if it is
  too large, the real-key proof is a manual check and the pull request names it as
  unverified.
- No artifact input: a test that seeds mirror and materialisation rows and shows the manifest is
  identical with and without them.
- Payload decoding, over fixtures in Homebrew's serialised per-tag form (not the public formula JSON):
  an omitted `revision` decodes as 0 and the manifest carries revision 0; an unknown formula member
  refuses the snapshot `unsupported-client-profile`; an unknown dependency tag or requirement name
  makes the record unusable; a requirement folded into `stable_dependencies` as `":xcode"` refuses
  `unsupported-requirement`, and the same with a `":build"` context is ignored; `incompatible: true`
  refuses `platform-incompatible`; a `since` bound after the cell's release adds the dependency and
  one at or before it does not. Each of the four `stable_uses_from_macos` shapes decodes, and a bare
  string element, a bound key other than `:since` or a three-member element makes the record
  unusable. A literal decoder fails the first case and a lenient one the second.
- Dates (D16): `disable_args` dated after `generated_at` is admitted and reported as deprecated with
  its disable date; dated on or before it refuses `disabled-formula`. A `disable_args` dated the
  same UTC day as `generated_at` refuses, and a `generated_at` of 23:30 UTC with a `:date` of the next
  day is admitted, run under a process time zone of UTC+10 and of UTC-10. A `disable_args` without a
  `:date` refuses `disabled-formula`, a `:date` not in `YYYY-MM-DD` form makes the record unusable,
  and a `generated_at` sent as a string refuses the snapshot. The test runs the generator
  with an injected clock set years before and after and gets byte-identical output, so any wall-clock
  read fails it.
- Options (D11): a Brewfile corpus with optioned `brew` lines compiles to byte-identical policy
  before and after the `Entry` change, and generation refuses each optioned line `entry-options`.
- Real document: the B2 pull request runs the decoder over the T1 document and states its counts
  (records, omitted revisions, folded requirements, future disable dates) beside this page's
  measurement.

### AC7 exactly one manifest and snapshot per assignment lifetime

- Fleet assignment of manifest A: every active endpoint gets one new revision with a v3 payload whose
  single `versionLockAssignment` names A's digest and snapshot; the fetch returns that bundle.
- Lifetime: a later policy activation issues a new revision that still carries A with the same
  `issuedAt`; before the change, the existing code issues a revision without A, so this test fails on
  the base.
- Precedence: a device assignment B overrides the fleet's A for that endpoint only; clearing the
  device selector returns that endpoint to A; two groups at the same top priority give no lock and a
  conflict, and the endpoint still receives its package policy; a group assigned again at a newer
  group revision follows the new membership only.
- Clear: clearing the fleet selector reissues bundles without an assignment for every endpoint that
  no other selector locks.
- Reissue only on change: assigning the same manifest the endpoint already carries issues nothing
  for it.
- Capability gate (D9): one fleet lock over two endpoints, one whose latest session carries
  `version-locking-visibility/v1` and one with a v2-only session. The first gets v3 with the lock;
  the second gets a v2 bundle with the same package payload and shows `awaiting-agent-capability`.
  On the base this fails, because issuance signs v3 for any endpoint with a row. The second endpoint
  then authenticates a session with the capability and fetches: a new revision carries the lock.
  Fetching again with the old session issues a new revision without it, never the cached one.
- Tie skip: endpoint E is in two groups tied at the top policy priority. A fleet assignment commits,
  reissues every other active endpoint, skips E and shows its policy conflict. Without the skip the
  assignment aborts and the test fails.
- No bytes: the OpenAPI document has no route returning a snapshot document or bottle. A submitted
  document carries a unique marker in members the generator never derives (a formula's `desc` and
  `caveats`); after promotion, generation and assignment, no row of any new table, of
  `version_lock_manifests` or `version_lock_assignments`, or of the audit log contains the marker
  (`row::text LIKE`). Keeping the document or any underived member fails it.

### AC8 assignment, stale and replaced handling, conservative drift over authenticated HTTP

- Authenticated Owner with CSRF: snapshot, generate, assign, then read assignments and drift. An
  `Idempotency-Key` header is 400.
- Authorisation (D14): Admin, Operator and Auditor sessions get 403 on all three writes. An Owner
  without a fresh session gets 403 on snapshot and assignment and succeeds on generation. An Owner's
  agent-grant session, even one granted `brewfiles.manage`, gets 403 on all three. Both capabilities
  are Owner-only, so no role can hold one without the other; the route authority manifest guard pins
  each route's capability, and swapping them fails it.
- Compare-and-set and replay: two different requests at the same `expectedSelectorRevision` give one
  201 and one 409. Two identical requests from one Owner racing at one revision give one 201 and one
  200 replayed. The same request from a second Owner, or one differing only in group priority or
  group revision, gives 409 `assignment-changed`. A clear of an empty selector is 409
  `nothing-to-clear`. A replay returns the first response's selector revision and reissued count,
  including after a Brewfile edit made the manifest stale between the two requests (replay comes
  before `stale-source`).
- Brewfile custody: a fleet apply deleting a Brewfile that has a generated manifest is refused
  `resource-in-use`, and a later clear of an assignment of that manifest locks the Brewfile and
  commits.
- Stale: generate, edit the Brewfile, assign gives 409 `stale-source`; an assignment made before the
  edit is listed as stale and its drift still compares against it.
- Replaced: assign A, then B; drift compares against B once B is issued; a signed receipt for A's
  revision is still accepted and is shown under A as history; the applied time shown for B comes
  only from B's revision.
- Cleared: after a clear, drift returns no rows for the endpoint and assignments shows no lock, where
  the slice 1 read would still compare against A (fails on the base).
- Conservative drift: an endpoint with a lock and no inventory head is `unproven` for every formula
  and its summary is not `exact`; an `applied` receipt does not change that.
- Legacy: an application-role insert into `version_lock_assignments` that names `signed_assignment`
  fails with a privilege error. The migration test proves the named failure for a legacy row above
  its endpoint's head, including an endpoint with no head row (head 0), and that a row at or below
  the head is listed as legacy without failing the read.
- Lock order: race tests in `internal/policy/concurrency_integration_test.go` run an assignment against
  fleet apply and against Brewfile activation, for the group and the device selector, with a barrier
  that holds each side after its first lock, in both interleavings. Each case must end with both
  committed or one refused with its documented conflict, and never with 40P01. Taking the Brewfile
  before the group makes the group-selector interleaving with fleet apply deadlock and fails the
  test.
- Fetch race: the same harness runs a device-selector assignment against that endpoint's agent policy
  fetch, and against operation creation and tap operation creation targeting it. In one interleaving
  the barrier holds the assignment after its last lock before `policy_state`, and in the other it
  holds the fetch or creation after `policy_state`, before its endpoint lock. Each case ends with
  both committed and never with 40P01. The fetch returns either the bundle from before the
  assignment or the reissued one. Taking the device selector's endpoint `FOR KEY SHARE` before
  `policy_state` makes both interleavings deadlock and fails the test.
- Retryable abort: a test transaction locks the device selector's endpoint `FOR UPDATE` and the
  assignment then blocks at step 6; the test transaction then asks for `policy_state`, which closes
  the cycle a tap operation start forms. Whichever side PostgreSQL aborts, the assignment either
  commits or returns 409 `assignment-conflict`, and on 409 no assignment row, selector revision or
  bundle was written.

## Build order

1. **B1** (no protocol dependency): migration and fragment (including the capability CHECK and the
   legacy column grants), the Brewfile parser marker (D11), generator over a verified-snapshot
   interface, generations, assignments and selector heads, the issuance change with the capability
   gate and the tie sentinel, deleting `Service.Assign` and `Service.RecordReceipt`, the read changes,
   the generation and assignment routes and console. Snapshots in B1 tests come from the injected
   test key. Without B2 no snapshot can be promoted on a real instance, so the generation route has
   nothing to generate from; that is the intended dark state.
2. **B2** (after the protocol cut that the offline bundle's D1 names lands and is repinned): the real
   verifier with the pinned key, the snapshot route and the Snapshots panel.

A lock reaches a real endpoint only after the protocol capability cut and the macOS agent change in
[Capability gate](#capability-gate) as well. Both are separate work; B1 and B2 land without them
and stay dark for locks until they do.

## Out of scope

Promotion diff and vulnerability differences (slice 3); live populated proof (slice 4); enforcement,
artifact closure and any install, upgrade or downgrade (#303); the offline bundle's version index;
casks and third-party taps; deleting or retaining snapshots. An architecture filter is out too: a
manifest whose platforms omit an endpoint's architecture (any Intel Mac, given D15) still resolves for
it. That is accepted because the lock is advisory and drift compares versions only; a filter is a
follow-up.

## Sources

- [Homebrew security and supply chain](https://docs.brew.sh/Homebrew-Security-and-Supply-Chain):
  default API files are JWS-signed and verified before use; bottle checksums are recorded in the
  formula.
- [Homebrew JSON API](https://formulae.brew.sh/docs/api/): formula records carry versions, revision,
  dependency classes, per-tag bottle files with SHA-256, aliases, old names, and disabled and
  deprecated state.
- [Formula Cookbook](https://docs.brew.sh/Formula-Cookbook): which dependency classes are installed
  from a bottle, and when `uses_from_macos` applies on macOS.
- Homebrew source on `main` at `754c632`: `Library/Homebrew/api/formula_struct.rb` (`serialize`,
  `deserialize`), `Library/Homebrew/api/formula/formula_struct_generator.rb` (requirement folding,
  `incompatible`), `Library/Homebrew/utils.rb` (`deep_compact_blank`, `deep_stringify_symbols`),
  `Library/Homebrew/api.rb` (JWS verification, `metadata.generated_at`), `Library/Homebrew/formula.rb`
  (`disable!` with a future date) and `Library/Homebrew/formula_installer.rb` (build and test pruning
  for bottles).
- The measured document: `internal/packages.arm64_sequoia.jws.json` as served on 2026-11-26.
- [Fleet version locking](../fleet-version-locking.md) and [Offline mirror bundle](../offline-mirror-bundle.md)
  in this repository.
