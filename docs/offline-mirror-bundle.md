---
kind: design
reader: contributor
design_status: approved
---

# Offline mirror bundle

This page records a design. For how it works today, see
[Run an offline Homebrew mirror](offline-mirror-operation.md).

Status: contract, partly built. `brewmdm-mirror` provides export, import and a read-only report of imported
objects as standalone commands. [Run an offline Homebrew mirror](offline-mirror-operation.md) says how to use
them. The control plane does not yet capture a snapshot, author a generation, hold or release its
assignment, or accept its receipts, so steps 1 and 10 of the
[import order](#import-verification-order) are not performed: you pass the request digest to the import
command yourself. The endpoint has an admission check for online mirrors, but no imported object can
satisfy it until those control-plane parts exist. Managed offline operation therefore stays **off**.

The protocol schemas and limits file are not cut. The tool enforces the structural rules on this page and
your own byte and time budgets, not a protocol numeric limit. A later part must pass its rows in
[Tests a later implementation must pass](#tests-a-later-implementation-must-pass). For managed Macs, use
the online [customer-operated mirror materialiser](customer-mirror-materialiser.md).

A customer on a true air-gapped network cannot run the online materialiser: it claims one job at a
time from a reachable control plane and downloads from upstream. This page defines the bundle that
crosses the air gap instead, the order in which an import verifies it, the gate that keeps endpoints
on their previous mirror until a whole generation is verified, and how an imported object reaches
the existing endpoint admission path without a second authority.

## Binding conditions

These come from the redistribution decision for mirroring.
Removing any of them changes the legal analysis, so no part of this contract relaxes them.

- Customer-operated only. BrewMDM ships tooling and never holds or serves bottle bytes: no hosted
  mirror, no prefilled image.
- Upstream bytes are stored and served unmodified: no repackaging, rebuilding, re-signing,
  stripping or regeneration of signed API documents, OCI manifests or bottle blobs.
- Formula bottles only. A cask, or a request mixing a cask with formulae, fails closed before any
  download or publication.
- Each formula's declared licence travels with the bundle, and the customer holds any licence
  obligation arising from what it caches.

## Decisions

Each open choice is settled by established offline and air-gapped package-mirror practice:
content-addressed objects, upstream signatures as the only content authority, an independently
obtained expected digest for the transfer set, staging before exposure, a monotonic sequence number
per import, and one atomic switch between complete snapshots. Each is reversible by a later
reviewed change.

| # | Decision | Reason |
| --- | --- | --- |
| D1 | The request and manifest schemas, their limits file and the pinned upstream API verification key live in the protocol repository, beside the mirror coordinate records. This page cites that revision once it is cut. | The importer, the export tool and the control plane must agree byte for byte, and every numeric bound may only come from a `*-limits.v1.json` file. A control-plane-only format would put a second set of bounds outside the limits files. |
| D2 | The control plane authors the closure, as a frozen set of jobs, from a signed API snapshot it has verified. The export tool fetches exactly that set and resolves nothing. | The tool stays free of dependency resolution, as the materialiser page promises, and the authority that later admits an object is the one that chose it. |
| D3 | A bundle carries one complete generation: the whole closure for every declared cell. There are no delta bundles in v1. | A complete bundle verifies on its own. A delta depends on the destination's state, which the connected side cannot see. The importer may still reuse an identical object it already holds, by digest. |
| D4 | Every object is named and checked by its SHA-256 digest. No object is identified by a mutable tag, an index or a URL alone. | Content addressing makes objects immutable, lets generations share them safely and lets any reader detect substitution. |
| D5 | Each generation is served under its own generation-bound API and artifact prefixes. The switch from one generation to the next is the assignment release, a single database transaction, not a file rename on the mirror. | The client requests some objects by fixed name (the signed API documents), so a shared tree would need an in-place switch that storage and the database cannot commit together. Separate immutable trees leave the previous generation intact for endpoints that have not yet moved, and for rollback. |
| D6 | The assignment for a generation is authored when the generation is authored but held: its row exists, but it has no `mirror_assignment_targets` rows and no endpoint state. The frozen target snapshot is kept in the generation record. An Owner releases it, and only the release transaction writes its target rows and endpoint state, after the generation gate holds. | Today `PublishMirrorAssignment` writes target rows and every target's endpoint state in one transaction, so an endpoint would select a mirror before its content exists. Every reader that can return an assignment to an endpoint or advance its state (resolve, the receipt and effective-report routes, and `mirrormaterialization`'s `CurrentAssignment`) finds it through its target rows, so leaving them out hides a held assignment from all of them without changing any query. `FindMaterialisation` does not go through target rows; its safety rests on the order of the admission refusal checks (see [Admission of an imported object](#admission-of-an-imported-object)). A released-state filter would need adding to each query, now and in future, and one missed filter reopens the hole. Owner release matches the existing publication authority, and keeps a customer-machine materialiser credential from ever moving endpoints. |
| D7 | The bundle carries no signature of its own. | Content authority is upstream's JWS and checksums; transfer authority is the request digest the importer fetches from the destination control plane. A bundle signature would need a new key, signing purpose and custody, and would add nothing either check misses. |
| D8 | Every job of a generation carries one common validity end, chosen by the Owner when authoring it. | Objects of one generation expire together, so a released generation never becomes partly admissible. The validity is a control-plane policy value, like the online job lifetime, not a protocol bound. |
| D9 | The control plane verifies and parses the snapshot transiently and keeps only its digests, the derived plan and a version index: for each formula name, the highest version and revision any accepted capture has carried. The index only ever rises; an audited override or a rollback never lowers it. The customer keeps the snapshot bytes. | The control plane needs the verified dependency graph, licences and digests to author the closure, and the version index to refuse an older snapshot; it does not need to hold or serve upstream content. |
| D10 | The first supported profile is macOS on arm64, with the exact bottle tags the plan names. | It is the only evidenced endpoint cell. Another cell needs its own client fixture (T1). |
| D11 | Retention starts as a report of what is pinned. Nothing in this contract deletes customer content. | A deleting tool on a customer's mirror is a larger trust request than this feature needs. The retention slice owns the choice. |
| D12 | Online attestation verification is not part of an offline generation. | It needs public network access, and the configured attestation batch in the protocol repository says not to use that opt-in on the offline path without a separate no-egress proof. |

## Roles and the transfer cycle

The **connected side** runs `brewmdm-mirror` with public egress and no control-plane access. The
**isolated side** holds the control plane, the importer, the customer's HTTPS mirror and the
endpoints. Nothing crosses the gap except files the customer carries.

1. **Capture.** On the connected side the tool fetches the signed API documents the client profile
   uses, unmodified, and writes them with their digests. It resolves nothing.
2. **Author.** On the isolated side an Owner submits the capture. The control plane verifies each
   JWS with the pinned key, refuses a snapshot it cannot verify, and computes the closure for the
   requested roots and cells. Using the protocol's package version order, it compares the whole capture,
   not just the closure, with the version index, and refuses a capture in which any formula is below
   its indexed maximum, unless the Owner explicitly accepts the listed regressions (audited) or
   authors the generation as a rollback. Neither exception lowers the index. It allocates the next
   generation number and writes, in one transaction, the export request (the plan bytes), the held
   assignment and the frozen job set (see [The generation](#the-generation)).
3. **Carry out.** The customer carries the canonical request bytes to the connected side.
4. **Export.** The tool checks the request against its retained capture by digest, fetches exactly
   the listed objects from the listed upstream origin, verifies each by digest while it streams,
   and writes the bundle. It writes the manifest last; any failure leaves no manifest.
5. **Carry in and import.** The importer verifies the bundle in private staging, publishes the
   generation tree, reads every object back through the customer's real HTTPS service and records
   the receipts (see [Import verification order](#import-verification-order)).
6. **Release.** An Owner releases the generation. The release transaction checks the
   [generation gate](#the-generation-gate) and only then advances endpoint state.

Steps 1 to 3 can be pipelined: an export may also carry a fresh capture for the next cycle, so a
steady state costs one round trip per generation. A capture is planning input only and is never
part of a generation's closure.

## The generation

A generation is the unit that is authored, transferred, verified and released whole.

| Part | Meaning |
| --- | --- |
| Generation number | Positive integer allocated by the control plane, one above the instance's highest, under the publication lock; strictly increasing, never reused. It names the generation-bound prefixes and orders imports. |
| Plan | The export request bytes. The existing `materialisationPlanId` names it and `materialisationPlanDigest` is the digest of its exact canonical bytes, so the plan identity the assignment and jobs already carry binds the whole closure. |
| Held assignment | An immutable `homebrew-mirror-assignment:v1` record whose configuration points at this generation's prefixes. There is no revision sequence: as `PublishAssignment` does today, its revision is allocated above the instance-wide maximum `assignment_revision` under the publication advisory lock, when it is authored. It is stored with no target rows and no endpoint state (D6); the frozen target snapshot stays in the generation record until release. Endpoints still only ever see increasing revisions, because release refuses a revision at or below a target's watermark. |
| Frozen job set | One existing materialisation job per object the client fetches by artifact path (each bottle blob and each digest-addressed OCI manifest), each carrying its object role, bound to the held assignment and the plan, all with the generation's common validity end. Signed API documents are bound by the plan and the generation receipt, not by jobs. |
| Generation receipt | One record per generation, submitted by the importer after every per-object receipt: the manifest digest and the served readback digest of every signed API document. |

The order of authoring is acyclic: plan bytes first (with job identifiers allocated in advance but
no job digests), then the held assignment that names the plan's digest, then the jobs that name both.
No digest depends on a digest that includes it.

A generation's stored state moves forward only: **authored**, then **imported** (generation receipt
accepted), then **released**. For a generation that is not **released**, three further states are
derived when read, never stored:

- **superseded**: some target's watermark is at or above the held revision;
- **expired**: its validity end has passed at database time;
- **blocked**: some endpoint in its frozen target snapshot is no longer active.

A released generation is never derived as superseded, even though its own release set each target's
watermark to its revision. Superseded and expired are monotonic, because watermarks and time only
increase; no separate transaction records any derived state, and a failed release writes nothing. A
superseded, expired or blocked generation can never be released: to move on, the Owner authors a
new generation, with a current target snapshot for a blocked one. Only **released** is ever visible
to an endpoint.

Operators should know the cost of this rule: any publication, online or another generation's
release, that reaches one of a generation's targets before its release supersedes the whole
generation. Its held revision is then below that target's watermark, and the only way forward is a
new generation and a full round trip across the gap. Plan online publications to those endpoints
around an air-gap cycle.

A rollback is never a return to an earlier generation's authority: it is a new,
higher generation whose closure equals the earlier one, which the importer may satisfy from retained
objects with fresh verification, readback and receipts.

Offline jobs are claimable only by a claim that names their generation. The online materialiser's
next-eligible claim never returns them, so the online path cannot complete part of a generation.

## Export request

The control plane writes the request; the export tool reads it and changes nothing in it. Every
member is required and non-null, and unknown or duplicate members are refused.

| Member | Meaning |
| --- | --- |
| `schemaId`, `protocolVersion` | Exact constants of the protocol cut (`urn:brewmdm:protocol:homebrew-offline-mirror-request:v1`, `1`). |
| `instanceId` | The destination control-plane instance. |
| `generation` | The generation number. |
| `materialisationPlanId` | The plan UUID; the request's own digest is the plan digest. |
| `clientProfile` | Closed identifier of the reviewed client behaviour profile: which signed API documents the client fetches, and that it fetches OCI manifests and bottle blobs only by digest. |
| `packageKind` | Constant `formula`. |
| `cells` | Exact `{platform, architecture, bottleTag}` cells, sorted by bottle tag. |
| `upstream` | The upstream API and artifact origins the export tool may contact, and nothing else. |
| `apiDocuments` | Each signed API document the client profile fetches: `{role, requestPath, sha256}`, where `requestPath` is relative to the generation's API prefix. For the current client that is the internal per-bottle-tag packages document (`internal/packages.<bottleTag>.jws.json`) for each cell, which current Homebrew always uses; `formula.jws.json` is listed only if the pinned profile fetches it. T1 fixes the list. |
| `rootFormulae` | The Owner's requested roots, sorted by name. |
| `formulae` | The closure: `{name, version, declaredLicence, runtimeDependencies, bottles}` for every formula reachable from a root on every cell, sorted by name. `declaredLicence` is the exact upstream licence expression from the verified snapshot. |
| `formulae[].bottles` | One entry per cell: `{bottleTag, manifest, blob}`, where `manifest` and `blob` are each `{materialisationJobId, upstreamPath, requestPath, sha256}`. Both digests come from the verified snapshot, and the blob digest must also be the manifest's single bottle layer. |
| `validUntil` | The generation's common validity end. |

The request carries no URL credential, token, endpoint identifier, personal data or mirror hostname
beyond the generation-bound coordinates the assignment already holds.

## Bundle contents

A bundle is one directory holding exactly these regular files and nothing else:

| Path | Content |
| --- | --- |
| `request.json` | The exact request bytes the control plane wrote. |
| `manifest.json` | The canonical manifest below. Written last by export. |
| `manifest.sha256` | Lower-case hexadecimal SHA-256 of `manifest.json` and one line feed. It detects media corruption only and authorises nothing. |
| `objects/sha256/<hex>` | Each distinct object once, named by its lower-case hexadecimal SHA-256: every signed API document, OCI manifest and bottle blob of the closure. |

Object names use a directory per algorithm rather than `sha256:<hex>`, because the colon is not
portable to common removable-media file systems. The generation-bound request paths the client uses
exist only in the published generation tree, which the importer builds from these objects.

### Manifest members

| Member | Meaning |
| --- | --- |
| `schemaId`, `protocolVersion` | Exact constants of the protocol cut (`urn:brewmdm:protocol:homebrew-offline-mirror-manifest:v1`, `1`). |
| `instanceId`, `generation`, `materialisationPlanId` | Copied from the request and required to equal it. |
| `requestDigest` | Digest of `request.json`'s exact bytes, the plan digest. |
| `clientProfile`, `cells` | Copied from the request. |
| `objects` | Every distinct object: `{sha256, byteLength, role}`, sorted by digest, with `role` one of `api-document`, `oci-manifest` or `bottle-blob`. `byteLength` is the length the export tool measured. A digest appears once; the same digest under two roles is refused. |
| `licences` | `{name, version, declaredLicence}` for every closure formula, sorted by name, equal to the request. It is a record for the customer's audit, not a rights verdict. |
| `exportedAt` | When the tool wrote the manifest. Evidence only; it decides no ordering or freshness. |

### Canonical encoding and digests

- `request.json` and `manifest.json` are UTF-8 JSON in the RFC 8785 canonical form, with no
  byte order mark and no trailing line feed. Arrays are sorted by the keys named above in ascending
  byte order, and each key is unique within its array. A reader decodes with the strict protocol
  decoder, re-encodes canonically and refuses bytes that differ; it never sorts or normalises on
  the reader's behalf.
- Object digests are lower-case hexadecimal SHA-256 of the exact upstream bytes, matching the
  existing `artefact_sha256` columns and Homebrew's own checksums.
- The request digest (the plan digest) and the manifest digest are SHA-256 of the exact canonical
  bytes, written as 43-character unpadded base64url, matching the existing plan and assignment
  digests.
- The numeric bounds (ingress bytes, nesting depth, JSON nodes, cells, roots, formulae, dependencies
  per formula, objects, name, version, tag and licence lengths, per-role and total object bytes) live
  only in the protocol cut's limits file. A customer may set tighter local limits, never looser ones.

## Authentic digest-only closure

An object belongs in a generation only when its digest is vouched for by an upstream signature,
directly or through a chain of objects that are themselves vouched for:

1. Each signed API document is authenticated by verifying its JWS against the pinned upstream key.
   Its digest in the plan is that of the exact signed bytes, never of a re-encoding.
2. A bottle blob's digest must be the `sha256` the verified document declares for that formula,
   version and bottle tag.
3. An OCI manifest is admitted only when the JWS-signed payload itself declares the per-tag
   manifest digest, so that the client requests it by `sha256:` reference and verifies it. Without
   one, Homebrew falls back to the index digest with an index media type, or to a version tag, and a
   tag can be moved to another manifest. A closure entry that would need a tag-addressed or
   index-addressed manifest is refused, and so is the profile that would need it. A digest that
   appears only in unsigned JSON does not count; T1 proves where it sits.
4. The manifest's layer descriptor must name the bottle blob's digest and length, and it must have
   exactly one layer.
5. The closure is complete: every runtime dependency of every root, on every declared cell, is
   present with its bottle for that cell. A platform-independent bottle tag satisfies a cell only
   where the verified document offers it for that formula, and the plan records the exact tag. A
   formula whose verified document declares no licence is refused at authoring.

Nothing outside this chain enters a generation: no bundle-supplied key, no decoded copy of a signed
document, no mutable tag, no external descriptor URL, no live lookup at import time and no source
build.

## Import verification order

The importer runs every step in private staging, in this order, and stops at the first failure.
**Nothing is published until every check has passed**, and no endpoint sees a generation until its
release.

1. **Destination authority first.** With the materialiser credential, fetch from the destination
   control plane the generation's request digest and state. Refuse if the generation is unknown, not
   in **authored** state, or numbered below the highest generation this importer has published
   locally. An equal number is accepted only as a resume, under the reuse rule in step 8. If the
   generation is already **imported** or **released** and its generation receipt equals the one in
   this importer's journal, the import has already succeeded: report success and stop.
2. **Bundle shape.** Accept only the four known paths. Refuse symlinks, hard links to files outside
   the bundle, special files, extra files and anything over the limits, before reading object bodies.
3. **Manifest.** Check `manifest.sha256`, decode with the strict decoder, refuse an unknown schema,
   version or client profile, and refuse bytes that are not canonical.
4. **Request.** The digest of `request.json` must equal the digest fetched in step 1 and the
   manifest's `requestDigest`. The manifest's copied members must equal the request's.
5. **Objects.** Copy each object into fresh private staging, hashing and counting as it streams and
   stopping at its declared length. Every object the request names must be present exactly once,
   and nothing else. Later steps read only the staged copies, never the media again.
6. **Signatures and closure.** Verify each staged API document's JWS with the pinned key, then check
   the verified payload against the request: versions, licences, dependency closure, bottle digests,
   manifest digests and layer descriptors, as in
   [Authentic digest-only closure](#authentic-digest-only-closure).
7. **Generation tree.** Build the generation tree in staging from the staged objects at the request
   paths. An identical object the customer mirror already holds may be reused by hard link or
   reflink (a copy-on-write clone) on the same file system, never by symbolic link. Reuse saves
   space only; the readback in step 9 is the check that matters.
8. **Publish.** Move the complete tree into the served root at its generation-bound prefix in one
   rename on the same file system. An existing tree at that prefix is reused only when every file in
   it is byte-identical; otherwise refuse. The tree is served but unreferenced: no assignment points
   at it until release.
9. **Readback.** Fetch every object through the customer's real HTTPS service at its exact
   generation-bound URL, with the same TLS identity and request semantics endpoints use, and compare
   digest and length.
10. **Receipts.** Claim the generation's jobs with the generation-scoped claim and submit one receipt
    per job, then the generation receipt. A retry reuses the same receipt identifier and identical
    bytes. Today `StoreMaterialisation` refuses any receipt for a claim that is no longer active with
    `ErrConflict`, before its replay comparison runs, and a stored record completes the claim. So a
    resend after a lost response would be refused. For a generation-scoped claim the receipt route
    therefore compares the resend with the stored record first: a byte-identical resend for the
    completed claim returns success, and anything else stays `ErrConflict`. Online claims keep
    today's behaviour.

A failure in steps 1 to 7 publishes nothing. A failure in steps 8 to 10 leaves a served, unreferenced
tree that no assignment can select, and the generation stays unreleasable; a rerun resumes from the
byte-identical tree. A lost response is an unknown outcome, never a success: the importer re-reads
the generation's state from the control plane before retrying, and never submits under new
identifiers. To make that possible across a crash, the importer keeps a durable local journal and
syncs each entry before it acts on it. Claim and lease identity is assigned by the server (the lease
identifier and generation come back in the claim response), so the journal records the server's
claim response as received, then each receipt and the generation receipt as the exact bytes it will
send, then each response. A retry resends the journalled bytes under the journalled claim. A job
whose claim lapsed before its receipt was accepted is claimed again under the existing lease rules,
and the new claim response and receipt are journalled before the receipt is sent. If the journal
itself is lost, the importer cannot prove what it sent; the Owner authors the generation again. Diagnostics name the rejection class and the object role, never paths on the media,
URLs, response bodies or credentials.

### Rejection classes

| Class | Raised when |
| --- | --- |
| `incomplete` | A named object, a manifest, a request or a closure dependency is missing. |
| `altered` | A digest, length, canonical form, copied member, signature or layer descriptor does not match, or an extra or duplicate object is present. |
| `wrong-platform` | A cell or bottle tag is outside the request or outside this importer's supported cells. |
| `unsupported-client` | The schema, version or client profile is unknown, or the closure would need a tag-addressed or index-addressed object. |
| `unauthorised` | The destination does not hold this generation in **authored** state, the request digest differs, or the generation number is below the last one published (or equal to it without a byte-identical resume). |

Every refusal leaves the served root, earlier generations and control-plane state unchanged, apart
from the importer's own bounded diagnostics.

## The generation gate

**An assignment never advances before its whole generation is published and verified.** Endpoint
state (`mirror_assignment_endpoint_state`) has three writers today, all in
`internal/mirrorassignment`:

- publication: `PublishAssignment` upserts every target's state;
- the endpoint's receipt route: `ReportReceipt`, through `EndpointState` and `SaveEndpointState`
  (`advanceWatermark`);
- the endpoint's effective-report route: `ReportEffective`, through the same two calls
  (`transition`).

The endpoint's resolve route (`Resolve`) writes nothing, but serves the assignment it finds. For an
offline generation, release takes publication's place. The other two writers are refused for a held
assignment: each first looks the assignment up through `GetMirrorAssignmentForEndpoint` and
`GetCurrentMirrorAssignmentForEndpoint`, which join `mirror_assignment_targets`, find no row and
return unauthorised before any write. Resolve finds nothing for the same reason. So release is the
only writer that can move an endpoint to an offline generation. Under the same lock
`PublishMirrorAssignment` takes, and using database time sampled after every blocking read, it
requires all of these, or changes nothing. First, as `PublishAssignment` does with its publication
receipt, it looks up the release receipt by idempotency key: an exact retry of a release whose
response was lost returns the original success without running the checks, and a different request
under the same key is a conflict. Then:

1. the Owner's authority, repeated in the transaction as publication does today;
2. the generation is **imported**, not superseded, and its validity end is still ahead;
3. the generation receipt's manifest names the plan digest, and its served readback digest for
   every signed API document equals the plan's;
4. every job in the frozen set has exactly one verified record from a completed claim under the
   generation-scoped claim, with the served digest and URL equal to the job's, and the count of such
   records equals the size of the frozen set;
5. every endpoint in the frozen target snapshot is still active (otherwise **blocked**), and the
   held assignment's revision is above each one's highest assignment revision (otherwise
   **superseded**); the release then fails and writes nothing.

Only then does the transaction write the held assignment's target rows from the snapshot, advance
each target's endpoint state to it, append
the publication audit event and record an idempotent release receipt. A release that fails any
check leaves every endpoint on its previous assignment.

## Admission of an imported object

The existing service stays the only authority. `AdmitArtifactOperation` with
`AdmissibleOperation`, `CurrentAssignment` and `FindMaterialisation`
(`internal/mirrormaterialization`) admits an imported object exactly as it admits an online one:

- The held assignment is invisible until release because it has no target rows. The endpoint's
  resolve finds nothing new, its receipt and effective reports for it are refused without writing,
  and `mirrormaterialization`'s `CurrentAssignment`, which joins endpoint state to target rows,
  cannot return it. Before release every imported record is inert: an endpoint's request still names
  its previous assignment, or none, and admission refuses with an existing reason such as
  `no-current-assignment`, `assignment-mismatch` or `no-materialisation-record`.
- `FindMaterialisation` is the one reader that does not join target rows: it looks records up by
  the request's job and assignment, so given a held assignment's tuple it would find an imported
  record. It is safe only because `admissionRefusalReason` checks `no-current-assignment`,
  `assignment-not-selected` and `assignment-mismatch` (against `CurrentAssignment`, which cannot
  return a held assignment) before it looks at the record. That order is load-bearing; T9 pins it.
- After release the endpoint selects the assignment through the existing receipt and effective-report
  routes, and `FindMaterialisation` finds the imported record through its job's assignment and
  plan, as it does online. Every existing refusal reason still applies, including `stale` when
  the generation's validity end passes.
- Imported records carry their provenance (offline import and the generation number) so that a
  record never claims a live upstream read. The record's upstream digest is the digest the importer
  verified from the staged copy, which the control plane authored from the verified snapshot.

No route, credential, bearer, cached permit or import-side branch admits anything. The admission
request gains only the digests the endpoint observed for every signed API document the client
profile fetches and for the OCI manifest, which the next section needs. Each cell has its own
packages document, so the endpoint's observed document must equal the plan's entry for its own
bottle tag, and the manifest digest the plan's entry for that job. For an offline generation's job they must equal the plan's,
or the decision is the existing `artefact-mismatch` refusal; online admission is unchanged. This is
a further condition on the same decision, recorded in the same decision row.

## Same-byte launch proof

The bytes an endpoint installs must be the bytes the control plane authored, the export fetched, the
import verified, the mirror served and admission compared. The chain is one digest per object:

| Point | Digest checked |
| --- | --- |
| Authoring | Taken from the JWS-verified signed API document. |
| Export | Upstream bytes hashed while streaming. |
| Import | Staged copy hashed, then signature and closure checked. |
| Readback | Served bytes at the generation-bound URL hashed. |
| Admission | The endpoint's observed API document, manifest and bottle digests equal the record and the plan. |
| Launch | The client receives only bytes whose digests are the admitted ones. |

The last row is for the endpoint admission call to build: the endpoint resolves the launch tuple
once, has exactly that tuple admitted, and then lets the client read only those exact bytes, either
from a digest-checked local copy or through an operation boundary that checks each response against
the admitted digests before the client sees it. Homebrew's own JWS and checksum checks stay on as a
second layer, but they cannot catch a substituted document that is authentic yet older. If the
pinned client cannot be held to the admitted bytes, offline admission stays off.

Three client fallbacks must be contained for the launch to hold:

- When a download from a custom `HOMEBREW_API_DOMAIN` fails, current Homebrew retries the default
  public API domain unconditionally (`Library/Homebrew/api.rb`). There is no API no-fallback
  switch, and `HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK` does not cover API downloads; this is the
  case the coordinates' `publicAPIFallback: forbidden` exists for. Only the operation boundary
  stops it, by denying every origin except the generation's.
- When `HOMEBREW_BOTTLE_DOMAIN` is set to a custom value, current Homebrew adds the public
  `ghcr.io` registry as a fallback mirror for the manifest request (`Library/Homebrew/bottle.rb`).
  The offline profile never sets `HOMEBREW_BOTTLE_DOMAIN`: the coordinates mapping sets only
  `HOMEBREW_API_DOMAIN`, `HOMEBREW_ARTIFACT_DOMAIN` and `HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK`.
  The endpoint removes any inherited value from the child's environment, and the operation
  boundary still denies `ghcr.io` and every origin except the generation's. That way T11 and T13
  can observe that no attempt reached another origin.
- When an API download fails, current Homebrew can fall back to a cached, previously verified
  payload (`Library/Homebrew/api.rb`). The launch therefore starts from an operation-scoped API
  cache that holds only the admitted documents, never the endpoint's general Homebrew cache.

## Retention pins

An object is pinned while any of these needs it: a released generation that is the current
assignment of any target endpoint; an admitted delivery attempt that is still active; or a released
generation inside the Owner's rollback window. Pins are derived from current assignments, operations
and the window each time, never from a stored copy, and a pin is taken before a generation is
released or an attempt admitted. The retention slice owns the report and any later collection; until then nothing
deletes customer content, and a failed or superseded generation tree is simply reported unpinned.

## Threat model

The customer mirror operator is trusted for availability, not for content. The media and the
connected side are untrusted. The control plane is trusted for the plan and for admission.

| Threat | Control |
| --- | --- |
| A bottle, manifest or API document altered on the media or the mirror | Digest at every step; JWS verification; readback; admission and launch digest checks. |
| A self-consistent replacement bundle | The request digest comes from the destination control plane, not the media; `manifest.sha256` authorises nothing. |
| Replay or rollback of an older bundle | Strictly increasing generation numbers checked by the control plane and the importer; release refuses a revision at or below a target's watermark. |
| An authentic but older signed snapshot | Authoring refuses a closure that lowers any formula's version, except an Owner-authored rollback; admission compares the observed API document digest with the plan's. |
| Freeze: no new generation ever arrives | Visible, not prevented: each generation's authoring time and validity end are recorded, and an expired generation fails to refusal, never to fallback. |
| A partial generation reaching endpoints | A held assignment has no target rows, so resolve, receipts and effective reports cannot see or advance it; only release writes target rows and endpoint state, after the five gate checks; common validity. |
| A mixed generation (API from one, bottles from another) | Separate immutable generation-bound prefixes; the assignment points at one generation's pair. |
| An older authentic snapshot introducing a formula new to the closure at an old version | The whole capture is compared with the version index, a per-formula maximum that never decreases, so a capture with any formula below a version already accepted is refused. Two gaps remain. A capture that is older than current upstream but carries no lower version than the index is accepted, bounded by that floor and visible as the capture's age. And a bottle rebuilt upstream at the same version and revision is not detected by a version comparison. |
| Homebrew's fallbacks: the default public API domain, the public registry for manifests, or its cached API payload | The operation boundary denies every origin except the generation's; `HOMEBREW_BOTTLE_DOMAIN` is never set and is removed from the child's environment; the launch uses an operation-scoped API cache. |
| A tag or index moved upstream between authoring and export | Digest-only fetch; tag-addressed objects are refused. |
| A cask or source build slipping in | `packageKind` is constant `formula`; a cask fails before any download; the mirror configuration keeps `sourceBuildFallback: forbidden`. |
| Path traversal, symlinks or special files on the media | Known paths only, regular files only, fresh private staging. |
| Resource exhaustion from a hostile bundle | Limits checked before allocation or while streaming; streaming stops at the declared length. |
| The online materialiser completing part of a generation | Offline jobs are claimable only by the generation-scoped claim. |
| A materialiser credential advancing endpoints | Only an Owner release writes endpoint state. |
| Leaks through diagnostics | Class and role only; no paths, URLs, bodies or tokens. |
| Licence obligations misattributed | Declared licences travel and stay auditable; the customer operates the mirror and holds the obligation. |

## Out of scope

- Managed authoring, release and offline admission, which stay off until built and reviewed.
- Casks, source builds, cells other than D10's, delta bundles, BrewMDM-held bytes and any hosted or
  prefilled mirror.
- Online attestation verification on the offline path (D12).
- Deleting customer content (the retention slice decides collection).
- The embedded availability index, which stays advisory and is never an input to a closure or an
  admission ([embedded availability index](embedded-availability-index.md)).
- Any change to the online materialiser.

## Tests a later implementation must pass

Each test must fail on the code before its slice and pass after. Protocol conformance proves only
decoding; the behaviour rows need the production paths named.

| # | Slice | Test | Fails when |
| --- | --- | --- | --- |
| T1 | protocol, export | A retained fixture, cleared for retention, from the pinned client shows it fetches the signed API documents, then OCI manifests by `sha256:` reference and bottle blobs by digest, with nothing by tag. | The client asks for any tag-addressed or unlisted object; the profile then stays off. |
| T2 | protocol | Valid and invalid vectors for both records in all three languages: every member missing or unknown, duplicates, non-canonical bytes, unsorted arrays, each limit. | Any language accepts an invalid vector or applies a different limit value. |
| T3 | export | Export of a fixture request writes a bundle whose manifest validates and whose objects are byte-identical to the upstream fixture. | One byte differs, or the manifest is not canonical. |
| T4 | export | A request containing a cask, and one whose object download fails mid-stream, each leave no manifest and make no upstream call after the refusal. | A manifest or a partial bundle remains. |
| T5 | import | One bundle per rejection class (missing object, flipped byte, wrong cell, unknown profile, wrong request digest, replayed generation) leaves the served root byte-for-byte unchanged. | Anything under the served root changes, or the class is wrong. |
| T6 | import | A crash injected after each import step, and a lost response to each claim, each receipt and the generation receipt, leaves either nothing served or a complete, unreferenced, byte-identical tree. A rerun succeeds by resending journalled bytes under the journalled claim: a resend for a job whose record was stored returns success, and an imported generation whose receipt matches the journal counts as already done. | A partial tree is served, a rerun needs new identifiers, a byte-identical resend for a completed claim gets `ErrConflict`, or a completed import is refused as `unauthorised`. |
| T7 | import | An imported bottle and the bytes read back from the served URL are byte-identical to the exported one. | They differ. |
| T8 | control plane | With real Postgres and production routes: (a) before release, an authenticated target agent calls resolve, posts a receipt and reports `selected` for the held assignment; resolve returns nothing new, both reports get the routes' unauthorised response, and no target row, endpoint state or `mirror_assignment_events` row is written; (b) release refuses while any one job lacks its record, the generation receipt is missing, a readback digest differs, validity has passed, a target's watermark is at or above the held revision, a target is inactive, or the Owner's authority is missing or stale; no target rows or endpoint state are written in any case; (c) an online publication to a shared target races the release: whichever commits first, the other sees a consistent result (release reads superseded, or the online revision supersedes the released generation normally), and no endpoint watermark ever decreases; (d) an exact retry of a completed release returns success without re-running the gate. | The agent sees the held assignment; any target row, event row or endpoint state is written before a successful release; or a watermark decreases. |
| T9 | control plane | After a successful release every target resolves the held assignment and admission admits exactly the imported tuple. Before release, the same request, carrying the held assignment's tuple and an imported record's job, is refused with an assignment reason (`no-current-assignment`, `assignment-not-selected` or `assignment-mismatch`) and never reaches a record decision. An observed packages document from another cell's plan entry is refused as `artefact-mismatch`. | Admission admits before release, a pre-release refusal carries a record reason, or another cell's document is accepted. |
| T10 | control plane | The online next-eligible claim never returns an offline job, and a materialiser credential cannot release. | Either succeeds. |
| T11 | admission | On the production containment path, the mirror substitutes the API document, manifest or bottle between admission and launch; each launch fails closed with no install and no other origin contacted. The mirror also withholds the API document, and the boundary's record shows the client's attempt on the default public API domain was denied. | Any substituted byte reaches the client, or a default-domain attempt is not denied at the boundary. |
| T12 | retention | A pinned object is reported pinned for each of the three reasons, derived from current state. | A pinned object is reported unpinned. |
| T13 | live proof | Live, egress denied: cold and warm installs from an imported generation succeed; withholding one object fails closed; withholding the API document fails closed, and the boundary shows the default public API domain attempt was denied. | An install contacts a public origin, succeeds with an object withheld, or the default-domain attempt is not observed as denied. |

The [optional synthetic proof](offline-mirror-operation.md#synthetic-check-from-a-source-checkout)
checks fixture installs and a missing bottle under loopback-only networking. It covers a subset
of T13 and does not replace no-egress proof for a live endpoint.

## Related pages

- [Run an offline Homebrew mirror](offline-mirror-operation.md): the operator procedure for the parts that
  are built.
- [Customer-operated mirror materialiser](customer-mirror-materialiser.md): the online tool whose
  publication and readback rules the importer reuses.
- The protocol repository's mirror coordinate and assignment lifecycle batches define the records
  this page builds on, and its planning batch for Linux platform and mirror planning holds the
  section this contract settles.
