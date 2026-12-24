# Upgrade-safety policy and deferral contract

This is the design for BMC-0095, BMA-0059 and BMP-0020 (upgrade safety).

## Decision

Upgrade safety is signed per-package intent plus an endpoint-reported state machine. It never grants
an operation, kills a process, adds a privilege path, or weakens the existing containment and final
policy recheck. The control plane may offer an upgrade only through the existing operation path; the
endpoint evaluates blocking state immediately before the existing mutation boundary.

The authoring model stores nullable `deadlineOffsetSeconds`. A non-null value from zero through
`maximumUpgradeDeadlineHorizonSeconds` is accepted; an over-bound or negative value is refused rather
than clamped. In one serializable transaction locked by
`(deviceId, package)`, the first effective required package needing an upgrade creates an immutable
`upgradeRequirementId` UUID and either null or the server-anchored absolute `deadlineAt`. An initially
null deadline may become non-null once, anchored when the non-null offset first becomes effective; a
non-null deadline cannot move or become null while the required term remains. The key survives target-version changes: a
newer available target replaces `targetVersion` but cannot move the deadline. Policy re-signing and
concurrent resolver runs return the same ID/deadline. Removing the required term atomically retires
the ID; a later re-add creates a new ID and anchor. The wire carries the ID, target and absolute time,
not the relative offset.

`upgradeRequirementId` is the lifetime coordinate for the required package; `deferralId` is the
coordinate for one ordinary upgrade offer. A target-version, blocking-behavior, blocker-list,
quiet-hours, or null-to-anchored-deadline change under the same requirement closes the current deferral as
`superseded-policy-changed`; a later offer starts sequence zero under a new `deferralId` while
retaining the requirement ID, absolute deadline, cumulative deadline disposition, and saturated
deferral count. A policy re-sign with a byte-equivalent `upgradeSafety` entry still invalidates the
old policy-bound ordinary offer and closes it as `superseded-operation-invalidated`; it does not
create a new requirement or deadline. Removing the required term closes every pre-start deferral as
`cancelled-requirement-removed`. A later re-add has a new requirement ID, deadline, and zero count.

## Signed policy fields

`effective-policy.v2` gains optional closed `upgradeSafety`:

```text
upgradeSafety {
  quietHours: null | {
    timeBasis: device-local
    startMinuteOfDay: 0...1439
    endMinuteOfDay: 0...1439
  }
  packages: [
    {
      upgradeRequirementId: UUID
      package: { kind: formula | cask, identity: canonical package identity }
      targetVersion: bounded exact version text
      blockingBehavior: defer | notify-then-proceed | proceed
      blockingProcesses: [
        { kind: bundle-identifier, value: canonical reverse-DNS bundle identifier }
      ]
      deadlineAt: null | Unix seconds
    }
  ]
}
```

When `upgradeSafety` is present, both shown members are required; absence means no upgrade-safety
intent, while a present empty `packages` array is authoritative no entries. Every package entry and
every member shown inside it is required, including nullable `deadlineAt` and the possibly empty
`blockingProcesses` array. Package keys, then blocking-process identifiers, are canonically sorted and
duplicate-free. An entry applies only to an upgrade of that exact package. `deadlineAt` is legal only
for a currently required upgrade. `defer` requires a non-empty blocking list. `notify-then-proceed`
notifies once, observes the
generated grace period, rechecks policy/process state, and then proceeds; it does not terminate a
process. `proceed` records observed blockers but adds no delay after a complete detector pass. Unknown
process identity, partial enumeration, or detector failure is `detection-unavailable` under every
behavior and fails closed without starting the mutation.

Quiet intervals are half-open `[start, end)`. A window crossing midnight has start greater than end;
equal values mean quiet all day. A repeated fall-back civil minute is quiet if either mapping lies in
the interval; a skipped spring-forward minute never occurs. Missing or unavailable local civil time
stays quiet until the deadline. At or after the deadline the next cadence may proceed despite a
positively detected blocker and quiet hours. `detection-unavailable` remains fail-closed even after
the deadline and records `deadline-blocked-detection-unavailable`. No process is killed.

## Deferral identity and state model

Add `schema/upgrade-safety-deferral.v1.schema.json`, identified by
`urn:brewmdm:protocol:upgrade-safety-deferral:v1`. The top level is a closed `oneOf` over
`upgradeSafetyStatus` and `upgradeSafetyReceipt`.

Status is an immutable event with exactly these members. Every member is required; only a type shown
with `null` may be null:

```text
upgradeSafetyStatus {
  schemaId: urn:brewmdm:protocol:upgrade-safety-status:v1
  protocolVersion: 1
  deferralId: UUID
  sequence: unsigned integer
  previousStatusDigest: null | SHA-256 base64url
  instanceId: UUID
  deviceId: UUID
  operationId: UUID
  deliveryAttemptId: UUID
  offerDigest: SHA-256 base64url
  policyIdentity: { effectiveRevision, authenticatedEnvelopeDigest }
  package: { kind: formula | cask, identity: canonical package identity }
  targetVersion: bounded exact version text
  upgradeRequirementId: UUID
  deadlineAt: null | Unix seconds
  deadlineDisposition: not-reached | blocked-detection-unavailable | forced
  state: one of the 12 states below
  deferralCount: unsigned integer
  observedBlockingProcesses: null | [
    { kind: bundle-identifier, value: policy-authored bundle identifier }
  ]
  observedBlockingProcessCount: null | unsigned integer
  observedAt: Unix seconds
  nextEvaluationAt: null | Unix seconds
  notificationGraceStartedAt: null | Unix seconds
  operationStartReceiptAcceptedAt: null | Unix seconds
  statusDigest: SHA-256 base64url
}
```

The first accepted event binds `deferralId` permanently to the authenticated device and the exact
stored ordinary `upgrade` offer tuple `(operationId, deliveryAttemptId, offerDigest)`. The offer target
must equal `package`, its target endpoint must equal `deviceId`, and its policy identity and signed
upgrade-safety entry must equal the event fields. The tuple, package, target version, requirement ID,
deadline and policy identity are immutable within that deferral. One ordinary offer may own at most
one deferral ID. A status never extends an offer lease, revives an invalidated offer, authorizes an
operation, or substitutes for acknowledgement, start, result, failure, or containment evidence.

`observedBlockingProcesses` is either null or a canonically sorted, duplicate-free subset of the
signed entry's `blockingProcesses`; `observedBlockingProcessCount` is null with it or equals its array
length. The status therefore reports only a count and identifiers the policy already authored. It
never reports process names, PIDs, paths, arguments, windows, users, foreground activity, captured
output, or a non-policy process identity.

The closed state graph is:

```text
evaluating
  -> deferred-blocking-process
  -> deferred-quiet-hours
  -> notification-grace
  -> ready
  -> detection-unavailable
  -> deadline-blocked-detection-unavailable
  -> deadline-forced
  -> superseded-policy-changed
  -> cancelled-requirement-removed
  -> superseded-operation-invalidated

deferred-blocking-process | deferred-quiet-hours | notification-grace |
detection-unavailable | deadline-blocked-detection-unavailable
  -> evaluating
  -> superseded-policy-changed
  -> cancelled-requirement-removed
  -> superseded-operation-invalidated

ready
  -> evaluating
  -> started
  -> superseded-policy-changed
  -> cancelled-requirement-removed
  -> superseded-operation-invalidated

deadline-forced
  -> deadline-blocked-detection-unavailable
  -> started
  -> superseded-policy-changed
  -> cancelled-requirement-removed
  -> superseded-operation-invalidated
```

The exact 12 states are `evaluating`, `deferred-blocking-process`, `deferred-quiet-hours`,
`notification-grace`, `ready`, `detection-unavailable`,
`deadline-blocked-detection-unavailable`, `deadline-forced`, `started`,
`superseded-policy-changed`, `cancelled-requirement-removed`, and
`superseded-operation-invalidated`. The four terminal states are `started` and the three non-mutation
closures. There is no `applied` or `failed` upgrade-safety state.

Sequence zero must be `evaluating`; no other state may create a chain. `ready -> evaluating` is the
only re-entry after a final live recheck finds changed blocker or timing state before ordinary start.
If that final recheck cannot complete at or after the deadline, `deadline-forced` enters
`deadline-blocked-detection-unavailable` and remains fail-closed even though the cumulative deadline
disposition is already forced.

All eight pre-start states may enter any applicable closure. Requirement removal selects
`cancelled-requirement-removed`. A changed target version, blocking behavior, blocking-process set, or
quiet hours under the same requirement selects `superseded-policy-changed`. An expired, cancelled,
replaced, lease-invalid, or policy-identity-stale ordinary offer with otherwise unchanged semantic
intent selects `superseded-operation-invalidated`. Those states record why evaluation stopped; they
never imply a start or result. Authority loss closes the server projection even if a crashed endpoint
cannot send the corresponding closure event. A later offer always uses a new `deferralId` and sequence
zero; it cannot continue, reset, or fork the old chain.

`started` is legal only after the control plane has already durably accepted an ordinary
`OperationStartRequestV1` for the exact bound tuple and policy identity and produced its matching
`OperationStartReceiptV1`. `operationStartReceiptAcceptedAt` must exactly equal that stored receipt's
`acceptedAt`. The upgrade-safety route checks that record before accepting `started`; it cannot create
it. `started` says only that the safety projection observed the ordinary start. The ordinary
`OperationResultReceiptV1.targetState` remains the sole `succeeded | failed` mutation result, and the
console joins that record separately. A missing upgrade-safety `started` event never invalidates an
ordinary start or result receipt, and an upgrade-safety event can never manufacture either one.

`deadlineDisposition` is cumulative per `(deviceId, upgradeRequirementId)`, including across new
deferral IDs. Its only legal progressions are `not-reached -> blocked-detection-unavailable -> forced`
or `not-reached -> forced`; equal successors are allowed and it never regresses. The blocked value
means the deadline was reached while a complete detector pass was unavailable. A later complete pass
may advance it to forced, preserving the earlier blocked event in the immutable chain. Once forced it
remains forced; a later detector failure still enters `deadline-blocked-detection-unavailable` and
fails closed, with the cumulative disposition remaining forced. A null `deadlineAt` permits only
`not-reached` and forbids both deadline states. At or after a non-null deadline, a complete detector
pass enters `deadline-forced`; it never enters `ready`, even when no blocker is present.

`deadline-blocked-detection-unavailable` may re-enter `evaluating` only when the detector can again
perform a complete bounded pass. That transition is not permission to start: the completed pass must
then produce `deadline-forced`, and only the ordinary start path may produce its receipt. A detector
failure before the deadline enters `detection-unavailable`; at or after it enters
`deadline-blocked-detection-unavailable`. Neither can transition directly to `ready`,
`deadline-forced`, or `started`.

`notificationGraceStartedAt` is null until the endpoint durably emits the one notification for a
`notify-then-proceed` semantic requirement. It then equals that event's `observedAt` and is copied
unchanged through later events and replacement-offer deferral IDs for the same target version,
blocking behavior, blocker set, and quiet hours. Offer expiry, retry, restart, and policy re-sign cannot
reset it. Once `observedAt` reaches `notificationGraceStartedAt + notifyThenProceedGraceSeconds`, a
complete pass may select `ready` without notifying again. Requirement removal or any semantic-policy
change closes the old chain; a later semantically new chain begins with null. A deadline may select
`deadline-forced` before grace expires.

State-dependent nullability is exact:

| State                                                               | observed blockers and count                                      | `nextEvaluationAt`                                       | notification grace                                   | ordinary start receipt                     |
| ------------------------------------------------------------------- | ---------------------------------------------------------------- | -------------------------------------------------------- | ---------------------------------------------------- | ------------------------------------------ |
| `evaluating`                                                        | both null                                                        | null                                                     | carried null or prior immutable start                | null                                       |
| `deferred-blocking-process`                                         | non-empty array and its count                                    | non-null and greater than `observedAt`                   | null                                                 | null                                       |
| `deferred-quiet-hours`                                              | array, possibly empty, and its count                             | non-null and greater than `observedAt`                   | carried null or prior immutable start                | null                                       |
| `notification-grace`                                                | non-empty array and its count                                    | exactly grace start plus `notifyThenProceedGraceSeconds` | non-null immutable start                             | null                                       |
| `ready`                                                             | array, possibly empty, and its count                             | null                                                     | null except completed notify grace carries its start | null                                       |
| `detection-unavailable` or `deadline-blocked-detection-unavailable` | both null                                                        | non-null and greater than `observedAt`                   | carried null or prior immutable start                | null                                       |
| `deadline-forced`                                                   | array, possibly empty, and its count                             | null                                                     | carried null or prior immutable start                | null                                       |
| `started`                                                           | array, possibly empty, and its count from the final live recheck | null                                                     | carried null or prior immutable start                | exact matching ordinary start-receipt time |
| any non-mutation closure                                            | both null                                                        | null                                                     | carried null or prior immutable start                | null                                       |

The detector must complete before any non-null blocker array is emitted. Before a deadline, evaluation
order is detector availability, quiet hours, blocking behavior, then ready. At or after a deadline,
a complete detector pass selects `deadline-forced` regardless of blocker or quiet-hour presence. A
process becoming clear may produce `ready`, but the ordinary start path still rechecks live processes,
policy, target, deadline, offer authority, and containment immediately before mutation. No status
permits a process kill. A restart resumes the durable requirement count, deadline disposition and
chain head; it cannot reset a count, change a deadline, reuse an old offer, or skip a transition.

`deferralCount` counts distinct entries into `deferred-blocking-process` for one device and requirement,
not replays, quiet-hour waits, notification grace, or detector failures. It carries unchanged across
target changes and new offers. It increments by one from `evaluating`, saturates at
`maximumDeferralCount`, and never wraps or causes a fresh requirement ID. Sequence starts at zero,
increments by exactly one within one deferral, and is bounded by `maximumStatusSequence`. Sequence zero
requires null `previousStatusDigest`; every later event requires the exact previous accepted digest.
On sequence exhaustion the endpoint fails closed, emits no wrapped event, does not open another
deferral for the same offer, and cannot start the operation. The server returns closed `409` for a
successor without changing the chain.

Receipt has exactly these required non-null members:

```text
upgradeSafetyReceipt {
  schemaId: urn:brewmdm:protocol:upgrade-safety-receipt:v1
  protocolVersion: 1
  deferralId: UUID
  sequence: unsigned integer
  statusDigest: SHA-256 base64url
  acceptedState: one of the exact 12 states
  acceptedAt: Unix seconds
  receiptDigest: SHA-256 base64url
}
```

It acknowledges durable control-plane ingestion only. It is not start authority, a mutation result,
or a containment receipt. The console uses the newest durably accepted status per current requirement
and displays the joined ordinary operation start/result independently.

## Digest, ingestion, replay, and bounded retention

`statusDigest` is unpadded base64url SHA-256 of the RFC 8785 canonical UTF-8 JSON encoding of the
complete status object with the `statusDigest` member omitted. `receiptDigest` uses the same rule for
the complete receipt with `receiptDigest` omitted. The constant schema ID remains in each preimage and
separates the two record domains. Null members remain present as JSON null, array order is retained,
duplicate object members are refused before canonicalization, and strings are not Unicode-normalized.
Integers must already satisfy the protocol's canonical unsigned safe-integer grammar. The strict Go,
Swift, and TypeScript implementations recompute rather than trust both digests and publish common
preimage-byte and digest vectors.

The dedicated authenticated route is `POST /agent/v1/upgrade-safety/status`. Authentication and a
re-resolved active device session bind `instanceId` and `deviceId` before body mutation. The immutable
idempotency coordinate is `(authenticated instanceId, authenticated deviceId, deferralId, sequence)`;
there is no `eventId` and no idempotency header. The server also verifies the ordinary offer binding,
chain edge, deadline/count progression, state-dependent fields, previous digest, and recomputed status
digest in one transaction.

For each active deferral, the control plane retains the newest `statusReplayEntriesPerDeferral` exact
canonical statuses and their exact generated receipts. Older accepted entries compact to one constant-
size checkpoint containing `compactedThroughSequence` and `compactedThroughStatusDigest`; compaction
does not change the chain head or current projection. Display history is separate: it retains only the
newest `statusHistoryEntriesPerDevice` accepted statuses per device and makes no replay promise.
Terminal exact replay entries and their checkpoint are retained for
`terminalReplayRetentionSeconds`, then discarded. The scalar deferral binding remains on its ordinary
operation-attempt authority record under that record's existing retention; it is not exact status or
receipt replay material. After the ordinary attempt itself is no longer retained, its unknown or
expired tuple is still ineligible to create sequence zero. A discarded chain therefore cannot reopen.

The route behavior is exact:

- the next sequence with the exact previous digest is accepted once and returns `201` with the new
  durable receipt;
- a canonical-byte-equivalent replay whose coordinate remains in the exact replay window returns `200`
  with the originally stored receipt;
- different canonical bytes or digest at a retained coordinate, a duplicate deferral ID under another
  offer, a second deferral ID for one offer, a sequence gap, wrong previous digest, impossible edge, or
  authority mismatch returns closed `409` without status, receipt, or projection mutation;
- a sequence at or below the compacted checkpoint, or a terminal replay after exact-retention expiry,
  returns `410` without attempting equality reconstruction and without mutation; and
- malformed, over-bound, non-canonical-integer, duplicate-member, or digest-mismatch ingress is refused
  before storage.

A lower sequence is therefore not promised an original receipt after eviction. The checkpoint prevents
it from being accepted as new, while the fixed replay window bounds exact status and receipt material.
A restart on either consumer reloads the stored chain head/checkpoint; in-memory replay knowledge is
never sufficient.

## Protocol schema changes

BMP-0020 makes these protocol changes:

- `schema/effective-policy.v2.schema.json`: add `$defs.upgradeSafety`, package/process/quiet-hour
  definitions and optional payload property `upgradeSafety`.
- `schema/effective-policy-limits.v1.json`: add `upgradeSafetyPackageEntries`,
  `upgradeSafetyTargetVersionUtf8Bytes`, `upgradeSafetyMinuteOfDayMaximum`,
  `blockingProcessIdentifiersPerPackage`,
  `blockingProcessIdentifierUtf8Bytes`, `notifyThenProceedGraceSeconds`, and
  `maximumUpgradeDeadlineHorizonSeconds`.
- add `schema/upgrade-safety-deferral.v1.schema.json` and
  `schema/upgrade-safety-deferral-limits.v1.json`.
- generate strict Swift, Go and TypeScript policy/status/receipt types; add state-transition tables
  and vectors covering deadline, midnight quiet hours, unavailable detection, duplicate/unsorted
  identities, unknown enums/members, replay windows/checkpoints, digest preimages, ordinary-start
  binding, over-bound ingress and every impossible edge/terminal.

The effective-policy limits freeze `upgradeSafetyPackageEntries=1024`,
`upgradeSafetyTargetVersionUtf8Bytes=8192`, `upgradeSafetyMinuteOfDayMaximum=1439`,
`blockingProcessIdentifiersPerPackage=32`,
`blockingProcessIdentifierUtf8Bytes=255`, `notifyThenProceedGraceSeconds=900`, and
`maximumUpgradeDeadlineHorizonSeconds=2592000`. The new limits file freezes `formatVersion=1`,
`protocolVersion=1`, `statusIngressBytes=65536`, `receiptIngressBytes=4096`, `nestingDepth=8`,
`aggregateJsonNodes=4096`, `maximumSafeInteger=9007199254740991`,
`maximumUnixSeconds=253402300799`, `uuidTextBytes=36`, `digestBytes=32`,
`digestBase64urlCharacters=43`, `upgradeSafetyStates=12` (the exact enum cardinality),
`maximumStatusSequence=9007199254740991`, `maximumDeferralCount=65535`,
`statusReplayEntriesPerDeferral=256`, `statusHistoryEntriesPerDevice=256`, and
`terminalReplayRetentionSeconds=86400`. Consumer-local copies or defaults are forbidden; generated
code imports these keys, and the policy-authored blocker array and target version reuse their single
effective-policy limit sources rather than duplicating numeric values.

The operation union and ordinary start/result meanings remain unchanged. The new schema cannot widen
an ordinary offer, start, result, failure, containment, lease, or policy authority.

The control plane owns offset-to-absolute deadline anchoring, signed policy production, durable status
ingestion, replay and owner readback. The endpoint owns process detection, durable transition state,
notifications and final live recheck. Both consumers must prove every new field and limit is read on
the production path; compilation after repin proves only compatibility.

## Related work and consumers

BMC-0097 version ceilings, BMC-0115 adoption provenance, and BMP-0018, BMP-0019, and BMP-0021 are not
part of this design. BMP-0020 adds no version comparator, ceiling, enrollment, managed-access,
tap, or adoption field. Their later contracts cannot reuse upgrade safety as admission authority.

| Consumer                     | Disposition required by BMP-0020                                                                                                                                                                                                                          |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| protocol Go/Swift/TypeScript | generate the exact policy/status/receipt types, 12-state transition table, canonical digest helpers and limit constants; reject impossible edges, field combinations, digest mismatches and replay gaps                                                   |
| control plane                | anchor immutable requirement/deadline coordinates, sign policy, bind each chain to one stored ordinary offer, enforce bounded replay/checkpoints, require the matching ordinary start receipt for `started`, and keep the ordinary result authoritative   |
| macOS agent                  | strictly decode policy, persist requirement count/deadline disposition/chain head, fail closed on detector or sequence uncertainty, close invalid offers, and perform the final detector/policy/offer/containment recheck through the ordinary start path |
| agent-core                   | source is unaffected; it needs a protocol repin and a new release before the products repin                                                                                                       |

## Future MDM attachment

MDM may deliver/display the same signed intent and state only; it cannot bypass the
detector, deadline semantics or ordinary containment gate.

A future MDM consumer may attach as another delivery mechanism for the same resolved signed
`upgradeSafety` intent and may display the same state/receipt records. It cannot bypass the endpoint
detector or containment gate, force a process kill, rewrite deadline anchors, or introduce a second
deferral state machine. A new MDM-only behavior requires its own closed enum case and
consumer changes.
