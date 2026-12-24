---
kind: design
reader: contributor
design_status: built
---

# Tap execution contract

This page records a design. For how it works today, see
[Separate observed taps from managed tap operations](guide/homebrew-management/index.md#separate-observed-taps-from-managed-tap-operations).

Status: frozen on 2026-08-13. This document defines the durable public
`tap-add` execution seam implemented by the control plane and macOS endpoint. It does
not change the protocol.

## Scope and invariant

One authenticated `TapOperationOfferV1` names one operation, one delivery attempt,
one endpoint/key authority snapshot, one effective-policy binding and one public tap.
The endpoint either refuses before launch or crosses one durable launch-intent
boundary. It never crosses that boundary twice.

The operation runs non-root through the existing containment coordinator. The root
helper is not contacted. No new Mach service or privilege path is permitted.
`credentialHandoff` is exactly `none`; neither the wire records nor the execution
environment can provide a credential value, selector, helper, keychain lookup or
fallback. A remote requiring authentication fails closed.

Exactly-once means at most one Homebrew mutation launch for a delivery attempt,
including across daemon restart. A crash can make the terminal outcome unknown; it
cannot justify another launch.

## Eight normative decisions

Each decision in this section is stated normatively once. Later sections refer to
the decision number rather than redefining it.

1. **Immutable custody root.** At offer receipt the endpoint computes one custody
   digest, stores it as a distinct immutable journal field, and sends that identical
   value on acknowledgement, start, failure and result. Let `frame2(x)` be the
   two-byte unsigned big-endian length of `x` followed by `x`; the value is unpadded
   base64url of `SHA-256(frame2(UTF8("brewmdm.tap-attempt-custody")) ||
   frame2(0x01) || frame2(UTF8(deliveryAttemptId)) || frame2(exactOfferBytes))`.
   It is not the journal-record integrity digest, and no later state or optional
   field enters it. The server stores it at the first accepted request and requires
   byte equality on every later request for that attempt.
2. **Journalled fixed plan.** Before start the endpoint stores the exact framed bytes
   returned by `BuildHomebrewDependencyPlanBytesV3` for operation `tap-add`, target
   `{kind:"tap", identity:<offer tap name>}`, and an empty package-reference list.
   Start ingress independently rebuilds those bytes from the retained offer tap name,
   stores their SHA-256 digest in the start row, and never learns the expected value
   from containment evidence. Result ingress accepts containment evidence only when
   its `planDigest` equals that stored digest.
3. **Evidence ordering.** Result ingress accepts a containment report only when the
   report's durable server `accepted_at` is strictly later than the start transaction's
   committed database timestamp. That one timestamp is stored as `started_at` and
   rendered unchanged as `startReceipt.acceptedAt`; neither client `requestedAt` nor a
   second clock read participates. Evidence accepted before or at start is a conflict.
4. **Launch pre-state equality.** Immediately before launch the endpoint obtains the
   authoritative pre-state again and requires its digest to equal the exact digest
   saved in the accepted start request. A mismatch permanently refuses launch and
   terminalises with bound `pre-state-changed` containment evidence; it is never a
   retry signal.
5. **Idempotent terminal recovery.** Containment-result recovery and latch clearance
   are repeatable with one effect, including a crash after latch clearance but before
   network result submission. Exact result bytes are fsynced before latch delivery or
   clearance; both use `(operationId, deliveryAttemptId, containmentReportDigest)` as
   their idempotency key. After the terminal receipt is fsynced, retirement unlinks the
   journal and fsyncs its directory before successor polling. Uncertainty after durable
   launch intent can produce `containment-unknown` but never another mutation launch.
6. **Unacknowledged prelaunch refusal.** The server accepts a terminal prelaunch
   failure from the offered state without an acknowledgement row, binds the request's
   custody digest to the attempt's exact offer bytes using Decision 1, and never
   creates an acknowledgement as a side effect.
7. **Empty tap home.** Tap execution alone passes a dedicated empty directory as
   `HOME` to the existing fixed-allowlist `HomebrewProcessEnvironment.make`. It opens
   an owner-only trusted parent with `O_NOFOLLOW|O_DIRECTORY`, creates a unique
   per-attempt child through that descriptor, opens the child the same way, and uses
   `fstat` plus descriptor-relative enumeration to require service-uid ownership, mode
   `0700` and zero entries. It holds both descriptors through spawn and,
   immediately before spawn, requires descriptor-relative no-follow stat to match the
   child's device/inode; failure refuses launch. The package install and upgrade paths
   keep the service-account home. No additional or ambient configuration source is
   introduced.
8. **Non-starvable policy convergence.** Every shared-worker cycle gives policy
   convergence an opportunity to make progress independent of tap drain state. A cycle
   performs at most one bounded tap state transition before that opportunity; a stuck,
   refusing or looping tap cannot postpone it, and tap launch never depends on refresh
   success.

## Public-DNS-only remote host barrier

Control-plane authoring and endpoint execution MUST apply the same host rule to every
tap Git remote. After the existing canonical HTTPS URL checks have extracted the
hostname, that hostname is accepted only when all of the following are true:

- it is lower-case ASCII without a trailing dot and is not an IPv4 or IPv6 address;
- it contains at least two dot-separated labels;
- every label is 1 through 63 characters, contains only `a-z`, `0-9` or `-`, and
  begins and ends with an ASCII letter or digit; and
- it does not end with `.local`.

Therefore single-label hosts such as `intranet` and local-use hosts such as
`host.local` are refused before an operation is authored or launched. This is a
syntactic, deterministic public-DNS-only barrier: it does not perform DNS resolution
or public-suffix discovery. All other existing canonical remote checks remain in
force, and this rule adds no protocol field or value.

The shared verdict corpus is `internal/tap/testdata/tap-public-remotes.v1.json` in the
control plane and is copied byte-for-byte to
`Tests/BrewMDMMacOSProcessTests/Fixtures/tap-public-remotes.v1.json` in the endpoint.

## Boundary event recorder and crash proof

One injected `TapAttemptEventRecorder` instance is shared by the real journal store,
network client, containment adapter and launch coordinator. Production may use a no-op
sink, but tests exercise the same call sites. Every event carries the operation id,
delivery-attempt id, a recorder-monotonic sequence, boundary name and `will` or `did`
phase. The closed boundary names are:

```text
journal-write journal-file-fsync journal-rename journal-directory-fsync
network-ack network-start network-failure network-result
containment-prepare containment-report containment-delivery latch-clear
launch-intent mutation-launch journal-retire policy-convergence
```

The real component records `will` immediately before the named side effect and `did`
only after success; a thrown recorder hook injects the crash at that exact call site.
The implementation must not emit a precomputed sequence from a test-only façade.
Within one attempt, `journal-directory-fsync.did` for a request precedes its matching
`network-*.will`; launch-intent's directory-fsync precedes
`mutation-launch.will`; result-ready's directory-fsync precedes
`containment-delivery.will` and `latch-clear.will`; and terminal-receipt directory-fsync
precedes `journal-retire.will`, whose successful directory fsync precedes the next tap
poll. Recovery reuses the same recorder and idempotency key rather than synthesising a
second sequence.

The restart matrix injects at `will` and `did` for every listed persistence and
side-effect boundary, restarts from the resulting durable bytes, and asserts: mutation
launch count never exceeds one; each network coordinate has at most one unequal value;
the exact durable request is the only replay; a missing or already-cleared exact latch
is accepted only after idempotent containment-report delivery succeeds; terminal
retirement precedes successor polling; and policy-convergence events continue under a
permanently refusing tap.

## Canonical cross-side fixture

The shared fixture is
`internal/tap/testdata/tap-attempt-trace.v1.json` with whole-file SHA-256:

```text
d3f8e786ece3ee95cc10ea67adef84396f651ec977d3857ed8917eaecf4ff44a
```

The top-level JSON is a fixture container. Every wire message is stored as a JSON
string whose UTF-8 contents are the exact message bytes: compact JSON, object keys
sorted by UTF-8 byte order, and no trailing newline. `planBytesBase64URL` decodes to
Decision 2's exact binary plan bytes. `containmentReport` is the exact canonical
report JSON, while `containmentReportAcceptedAt` supplies the server evidence time
used by the ingress test.

The three self-contained traces are:

- `successfulAttempt`: offer, acknowledgement request/receipt, start
  request/receipt, containment report, and result request/receipt;
- `prelaunchFailureAttempt`: a separate offer followed directly by the failure
  request/receipt, proving Decision 6 without an acknowledgement;
- `postStartFailureAttempt`: a separate offer, acknowledgement request/receipt,
  start request/receipt, and post-start failure request/receipt.

The control-plane fixture test must drive the real ingress in that order and prove
acceptance. Its negative half must change one coordinate at a time and prove conflict
for: custody digest on start, prelaunch failure, post-start failure and result;
containment acceptance time at or before start; containment plan digest; and launch
pre-state. Plan and pre-state cases are semantic mutations: regenerate canonical
report bytes and every derived report digest while leaving the independently stored
expected plan or start pre-state unchanged, then assert the binding conflict rather
than a generic digest error. After direct prelaunch failure, the test queries the
database and proves the attempt moved `offered` to `failed` with no acknowledgement or
start row. An acceptance-only fixture test is incomplete.

The endpoint copies the fixture verbatim and asserts this whole-file hash before
using it. It must produce the request bytes in all three traces exactly, while its
server double returns the recorded receipt bytes and enforces every real server rule.
A rule without a named enforcing line in that double is an uncovered finding. Before
the double is used for the positive trace, executable negative cases send wrong
custody, order, plan, pre-state and route-state values and require the same conflict
classes as the control plane; correct positive bytes alone cannot prove the double.

Separately, the endpoint test changes authoritative pre-state after the start receipt,
then proves zero containment mutation launches, durable terminal
`pre-state-changed` evidence, the same zero-launch result after every restart point,
and no interpretation of the refusal as retry authority. A scheduler test supplies a
tap that never completes and proves a policy-convergence opportunity on every bounded
cycle. These are behaviour tests, not fixture-byte substitutes.

Regression statement: these fixture assertions catch an endpoint that derives the
custody value from its mutating journal record, a server fake that echoes an incoming
digest without checking it, evidence created before start, a different containment
plan, a changed launch pre-state, and either failure route using the wrong state.

## Endpoint journal and durability

The tap journal is separate from the package-operation journal. Every replacement is
written to a temporary regular file, file-`fsync`ed, atomically renamed over the
record, then followed by an `fsync` of the journal directory. A network call or
mutation launch occurs only after that sequence succeeds. The integrity digest covers
the complete mutable envelope and every optional artifact; it is independent of
Decision 1's immutable custody field. Corrupt, partial or unrecognised records fail
closed.

The first durable record retains, byte for byte:

- the exact authenticated offer body received from the transport;
- operation and delivery-attempt UUIDs plus request and offer digests;
- endpoint, device-key, fingerprint and authority-version binding;
- effective revision and authenticated policy-envelope digest;
- canonical tap name, public HTTPS remote, connection trust and
  `credentialHandoff: none`;
- the immutable custody digest and the mutable record-integrity digest.

Before start, the record also retains the authoritative pre-state, Decision 2's plan
bytes, the policy identity rechecked for launch, and the exact acknowledgement
request and receipt. Every later network request and receipt is retained exactly.

## Ordered state machine

A request is durable before send; a receipt is durable before the next transition.

1. **`offer-received`** validates and fsyncs the exact offer and custody record.
2. **`ack-pending`** fsyncs the acknowledgement request, then sends it.
3. **`acknowledged`** validates and fsyncs the receipt; exact replay is allowed while
   the receipt is unavailable.
4. **`start-pending`** refreshes current authority and policy, records the pre-state
   and fixed plan, fsyncs the start request, then sends it.
5. **`start-authorized`** validates and fsyncs the receipt, then applies Decision 4.
6. **`launch-intent`** reserves and fsyncs a `containment-unknown` report plus the one
   irreversible marker. Only the live process that performed this fsync may call the
   existing containment coordinator's Homebrew executor.
7. **`result-ready`** fsyncs the containment report, post-state when available,
   `not-captured` output manifest and exact result bytes before containment delivery or
   latch clearance.
8. **`containment-delivered`** idempotently submits the exact report, persists its
   delivery witness, clears only the exact matching latch, then fsyncs this marker.
   A crash after clearance repeats this step without losing the already durable result.
9. **`result-pending`** sends only the durable result bytes; transport failure causes
   exact replay.
10. **`completed`** validates and fsyncs the terminal receipt, unlinks the journal and
   directory-fsyncs retirement before the worker may poll.

A durable `failure-pending` record may replace a prelaunch step. At or after
`start-authorized`, only a post-start failure or result may terminalise the attempt.
The exact failure request is fsynced before send and its receipt before completion.

## Restart recovery table

| Durable state | Recovery action |
|---|---|
| `offer-received` | Build, persist and send acknowledgement for the retained offer bytes. |
| `ack-pending` | Replay the exact request until its canonical receipt is stored. |
| `acknowledged` | Revalidate authority and policy, derive the fixed plan and pre-state, then continue. |
| `start-pending` | Replay the exact request; never create a different request or attempt. |
| `start-authorized` | Apply the saved launch checks and either reserve launch intent or terminalise. |
| `launch-intent` | Never launch; recover observable containment state or finish the reserved unknown report, then persist result-ready. |
| `result-ready` | Idempotently deliver the exact report and clear only its exact latch; the result bytes already exist. |
| `containment-delivered` or `result-pending` | Reconstruct nothing; replay the exact durable result bytes. |
| `failure-pending` | Replay the exact durable failure bytes. |
| `completed` | Unlink the journal and fsync its directory, then permit successor polling. |

Required evidence that is corrupt or unavailable stops the worker without polling.
Evidence belonging to one attempt can never be carried into another.

## Control-plane states and routes

The control plane durably distinguishes `offered`, `acknowledged`, `running`, and
terminal `succeeded` or `failed`. Schema section `000000000134_tap_execution_journal.sql`
adds the acknowledgement, start and failure records and required constraints.

Every route first authenticates the active device session and matches the frozen
endpoint, key, operation, delivery attempt and offer digest. Invalid,
unauthorised and conflict error classes remain distinct.

| Route | State accepted for first write | Exact replay | Other state or unequal replay |
|---|---|---|---|
| offer poll | `queued` creates `offered`; `offered` returns its canonical offer | same offer only | no successor while acknowledged/running |
| acknowledgement | `offered` | stored receipt | `409`; wrong binding is unauthorised |
| start | `acknowledged`, with current authority and offered policy identity | stored receipt | `409`; policy/authority change refuses |
| output chunk | never for tap v1 | never | refuse; tap output is `not-captured` |
| prelaunch failure | `offered` or `acknowledged`, before start | stored receipt | `409`; never supersede start/result |
| post-start failure | `running` | stored receipt | `409`; never supersede result |
| result | `running`, with bound ordered containment evidence | stored receipt | unequal replay is `409` |

Acknowledged or running attempts are not lease-requeued. Only an unacknowledged
`offered` lease may be reclaimed.

## Receipt authentication and replay

Acknowledgement, start, failure and result use the existing device-authenticated HTTP
transport. Active session, endpoint/key binding, offer digest and delivery-attempt UUID
authenticate and correlate each request. The server constructs a closed receipt only
after committing its transition and retains the exact bytes it returned.

The endpoint validates every receipt's schema, operation, attempt, offer and
request-specific digests before fsyncing it. Exact request replay returns the original
receipt; unequal replay at a used coordinate is `409` and cannot replace evidence.
Terminal receipt creation and transition are one PostgreSQL transaction, so races
produce one canonical receipt.

Receipts are never credential channels and contain no Git output, secret selector or
ambient-auth hint.

## Advisory review disposition

The design review raised ten objections. All were incorporated.

| Objection | Disposition |
|---|---|
| 1 — no shared observable recorder | Added the closed shared recorder API, real boundary call sites, event identity and happens-before rules. |
| 2 — recovery/clearance/retirement ambiguous | Fixed result-ready before delivery/clearance, the idempotency key, exact-latch replay, unlink plus directory-fsync retirement, and the full crash matrix. |
| 3 — server plan source ambiguous | Required start ingress to rebuild from the retained offer and never trust later evidence. |
| 4 — authoritative start time ambiguous | Bound `started_at` and receipt `acceptedAt` to the same committed database timestamp. |
| 5 — pre-state negative on wrong side | Added the endpoint zero-launch, durable-refusal and restart test. |
| 6 — mutation could false-pass on raw digest | Required semantic report mutation with derived digests regenerated. |
| 7 — absent acknowledgement not database proof | Added direct target-transition plus absence-of-rows assertions. |
| 8 — permissive fake survives positive bytes | Added executable bad-custody/order/plan/pre-state/state cases against the double. |
| 9 — empty-HOME pathname race | Replaced pathname checks with held descriptor-relative creation, inspection and device/inode verification. |
| 10 — unbounded nominal worker cycle | Bounded each cycle to one tap transition and required convergence progress under a nonterminating tap. |

The advisory also left containment-report and output-manifest digest relationships
unproven because their released protocol algorithms were outside its permitted scope.
That is rebutted as a contract gap: this document deliberately reuses the pinned
protocol's canonical digest builders rather than duplicating or changing them. The
local fixture validator recomputed both through that pinned implementation.
