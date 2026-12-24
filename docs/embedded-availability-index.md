---
kind: design
reader: contributor
design_status: built
---

# Embedded availability index

This page records a design. For how it works today, see
[the catalogue API reference](api/reference/catalogue.md).

Status: design record. The registry package, generator
and verifier described under "Version 1 canonical encoding and generator" below
are implemented, and the server publishes the embedded registry as its catalogue availability
baseline at startup.

## Decision and boundary

The design calls for every control-plane build to carry one derived availability
registry. It maps a package kind and canonical identity to bounded
platform/architecture status bitmasks and records when the mapping was built.
This would let the control plane answer baseline availability questions without
runtime egress.

The embedded payload contains only derived compile-time availability metadata.
It contains no bottles, OCI manifests, upstream signed API documents, artifact
bytes, hosted mirror, proxy, prefilled artifact image, download coordinate, or
fallback source. Nothing in the registry can be installed, downloaded, or
served as an installable object.

Crossing that line is not an implementation detail. If deriving or refreshing
the registry would require shipping an upstream signed document, manifest,
bottle, artifact URL, or artifact bytes, the work stops and returns to the
customer-operated mirroring boundary.

## Relationship to customer-operated mirroring

Online mirroring owns customer-operated online formula-bottle materialisation and
endpoint no-fallback behavior. Offline bundling owns customer-operated offline
transfer of the same immutable signed API, manifest, and bottle closure.

Their ruling remains binding: customer-operated mirroring is approved; a
BrewMDM-hosted mirror or prefilled artifact image is refused. The customer runs
the mirror inside its own network. BrewMDM may ship coordination tooling but
never holds or serves bottle bytes.

This registry is neither mirror mode:

- it has no artifact custody, serving, retention, eviction, license, or closure
  authority;
- it cannot make a materialisation plan ready or satisfy a missing mirror
  assignment;
- it cannot make an endpoint operation eligible when the required artifact
  source is absent; and
- its input digests and availability bits are not substitutes for upstream JWS,
  manifest, or bottle-checksum verification.

Offline bundling remains dependent on online mirroring's immutable object and endpoint
no-fallback contract. This design does not bypass that dependency by calling
metadata an offline bundle.

## Registry format

The registry is a versioned, deterministic, build-generated payload designed for
embedding in the server binary. It has a dedicated parser and query interface
and shares no type or interface with mirror coordinates, materialisation plans,
HTTP artifact clients, or artifact stores.

The closed manifest contains only:

- format identifier and version;
- registry build timestamp in canonical UTC;
- source-as-of timestamp in canonical UTC;
- generator version;
- SHA-256 digests of the verified build inputs, without retaining those inputs;
- the exact supported cell ordering;
- entry count and exact payload byte length; and
- SHA-256 of the canonical entry section.

The supported cell ordering is fixed for version 1:

1. `macos/arm64`
2. `macos/x86_64`
3. `linux/arm64`
4. `linux/x86_64`

Each sorted entry contains package kind, canonical identity, `knownMask`,
`bottleMask`, and `hardRefusedMask`. A set bit corresponds to the cell ordering
above. A known cell in neither status mask means `no-bottle`. Unknown cells are
not converted to `no-bottle`. The masks must be disjoint, be subsets of
`knownMask`, and obey the protocol rule that `hard-refused` applies only to a
cask on Linux. Bottle tags are not artifact coordinates; when operator detail
requires one, a separate bounded per-cell tag enum may be retained, with no URL
or digest-to-object mapping.

Identity order is bytewise and unique by `(kind, identity)`. The build rejects
unknown fields, duplicate identities, unknown cells, invalid status
combinations, non-canonical timestamps, digest mismatch, count mismatch, and
trailing data. Runtime load performs the same structural and digest validation
before publishing the registry to queries.

The build process may read verified upstream metadata as ephemeral input. It
emits only the derived format above. Source documents are not copied into the
repository, binary, container image, release archive, logs, test fixtures, or
operator API. The release chain vouches for the derived registry; its input
digests provide provenance but do not transfer upstream artifact authority.

## Sizing and build ceiling

The 2026-08-17 source measurement was 8,551 formulae, 7,700 casks, and 15.5 MB
for one signed Linux feed (14.3 MB payload). Four such feeds would be roughly
60 MB. Those feed bytes are excluded.

Version 1 has two independent hard ceilings: entry count and the byte length of
the full canonical payload, including the manifest. Both are defined in
`internal/availabilityindex/availability-index-limits.v1.json`.

The generator prints and records entry count, canonical byte length, and digest.
It fails the build if either ceiling is crossed; it never truncates, silently
drops identities, or falls back to embedding a source feed. The first
implementation must record the actual generated size in its acceptance
evidence. The input measurements above justify the ceiling but are not a claim
that an unimplemented registry has already been measured.

A ceiling increase is a reviewed format/sizing decision. It is not an automatic
response to build failure.

## Timestamp and staleness

The server calculates age from `sourceAsOf` and its current clock. A future date is invalid.
The release and scheduled refreshes use the older of the feeds' publication dates for both
`sourceAsOf` and the reproducible build timestamp `builtAt`. Repeating a refresh with the
same feeds, dates and generator produces the same bytes and digest. When run separately,
the generator accepts an explicit `builtAt` no earlier than `sourceAsOf`.

The fixed version 1 states are:

| Age | State | Authoring behavior |
| --- | --- | --- |
| 0 through 30 days | `current` | Return attributed baseline values and normal authoring warnings. |
| More than 30 through 90 days | `stale` | Return values labelled stale and add a registry-stale warning to every availability answer. |
| More than 90 days | `expired` | Return the historical value and provenance for inspection, but treat effective authoring availability as `unknown`; do not emit a package-specific availability claim. |

In **Settings > System**, read **Package availability index**. With catalogue
read access you can see **State**, **Built**, **Source as of** and **Digest**
for the active baseline. The state explains the age of a current or stale list.
For an embedded list this is the age of the shipped data. The server does not
contact Homebrew to check it.

If no index is active, the panel says so. If the read fails, choose **Refresh**.
An expired list or one with a future source date cannot establish availability.
Check [startup publication](#startup-publication) and the server log if a new
installation has no active index.

## Refresh behavior

Version 1 deliberately has no out-of-band registry upload, database override,
URL refresh, removable-media registry importer, or operator-authored patch. A
second mutable source would require its own signing, rollback, authorization,
atomic publication, retention, and audit contract and would undermine the
meaning of compile-time availability.

The image publisher runs `just availability-index-refresh release` once before Buildx. Both
platforms and any build retry use that working copy. The refresh requires Go, just and access
to the public Homebrew feeds. It needs no private token. The generator checks a temporary
registry before replacing the checkout's copy. Each kind must have at least 5,000 packages.

If either feed cannot be fetched or verified, or the new list fails its checks, the build
checks the committed snapshot. It must pass the same size checks, match its recorded digest
and have a source date less than 30 days old. Future dates fail. The job summary warns when
the build uses this snapshot. If neither list passes, publication stops.

The scheduled workflow (`.github/workflows/availability-index.yml`) runs the strict
`just availability-index-refresh` three times a month. It opens a pull request only when
the refresh succeeds and leaves any open refresh pull request alone. Local builds and
pull request builds use the committed copy.
See [Release images](release-images.md#package-availability) for offline builds.

A server gets a newer list only with a newer image:

1. the build embeds the registry, whose digest and size the refresh checks before publication;
2. the customer transfers the exact platform image through the existing
   release/deployment procedure, pinned to the selected commit and image child
   digest, and verifies the image's full revision provenance label;
3. the customer replaces the control-plane image and restarts it; and
4. authenticated operator readback confirms the expected registry digest,
   `builtAt`, `sourceAsOf`, and `current` state.

This path transfers BrewMDM software and derived metadata only. It does not
transfer an offline artifact closure and does not prefill a customer mirror.
Failure or rollback leaves the previously installed release and its honestly
aged registry; it never triggers public egress.

## Query and operator contract

The registry implements only a pure availability query:

`(kind, identity, platform, architecture) -> status, provenance, freshness`

It returns `unknown` for an absent identity or unknown cell. It cannot return a
URL, byte stream, manifest, blob, mirror assignment, materialisation readiness,
or operation admission. The reconciliation service attributes these
answers to `control-plane-baseline`; endpoint confirmation remains a separate
source with endpoint precedence for that endpoint's compliance.

The authenticated API and console use the copy frozen in
`catalogue-availability-reconciliation.md`: `no-bottle` means no prebuilt binary,
not cannot-install; only cask refusal is the hard signal. Operator status must
make an egress-denied answer distinguishable from a failed refresh: the expected
embedded origin is explicit and does not imply a live upstream check.

## Fail-closed separation and proof

Implementation acceptance must include all of the following:

1. **Payload exclusion:** inspect the exact embedded section and prove it
   contains only the closed manifest, identities, masks, optional bounded tags,
   and digests. Reject source documents, OCI media structures, artifact URLs,
   executable/archive magic, and any unrecognized field. This is structural
   validation, not a substring-only test.
2. **Ceiling:** generate the full registry, record entry count and exact bytes,
   and prove one-byte and one-entry overflow fail the build without truncation.
3. **Egress denied:** run the built control plane under an independently
   enforced all-egress deny, query every entry and all four cells through the
   real authenticated availability API, and prove complete deterministic
   answers plus zero attempted outbound connections. A mocked client or unused
   network fixture is not proof.
4. **No artifact source:** compose the registry with no configured or reachable
   mirror/artifact source and prove a managed operation requiring an artifact
   remains ineligible/fails closed. The registry must not satisfy any artifact,
   mirror-readiness, or fallback interface, and no download route may serve its
   raw payload.
5. **Freshness:** exercise current, stale, expired, future-time, malformed, and
   digest-mismatch cases through API and reachable console presentation.
6. **Refresh:** build two exact-revision control-plane images with distinct
   registry identities, transfer each by immutable child digest, verify its
   full revision provenance label, follow the customer-operated deployment
   path, and prove exact registry digest/timestamp readback and safe rollback.
   No registry-only import path is implied.
7. **Boundary documentation:** product documentation links the online and
   offline mirroring contracts and repeats that the registry provides no artifact custody,
   serving, fallback, or installation proof.

These checks prove an offline availability lookup. They do not prove a bottle
is installable, a customer mirror is complete, an offline bundle is
valid, or any Linux endpoint compliance behavior.

## Version 1 canonical encoding and generator

Version 1 fixes byte framing as follows. The generator and loader use the same
limits file for the ceilings, field
limits and freshness bounds.

- The payload is UTF-8: one manifest line, then the entry section. There is no other
  byte, no trailing data and no carriage return.
- The manifest line is compact JSON in fixed key order, ending in LF: `format`
  (`brewmdm-availability-index`), `version` (1), `builtAt`, `sourceAsOf`
  (`YYYY-MM-DDTHH:MM:SSZ`, UTC, no fraction, `sourceAsOf` not after `builtAt`),
  `generatorVersion`, `inputDigests` (lowercase SHA-256 hex, sorted, unique, `[]` when
  empty), `cells` (the four-cell ordering), `entryCount`, `entryBytes` and
  `entrySha256`. The loader decodes with unknown fields refused and then re-encodes the
  manifest, so any non-canonical spelling is refused.
- The exact payload length is the manifest line plus `entryBytes`; the manifest cannot
  record its own length. The loader checks the length against the ceiling and the section
  against `entryBytes` and `entrySha256`. The payload digest published as build evidence
  is the SHA-256 of the whole file.
- The entry section has one line per entry, sorted bytewise by kind then identity
  (`cask` before `formula`): `kind TAB identity TAB knownMask TAB bottleMask TAB
  hardRefusedMask LF`, each mask one lowercase hex digit (bit 0 is `macos/arm64`, bit 3 is
  `linux/x86_64`). Kinds are `cask` and `formula`. An identity is `[a-z0-9@+._/-]`, so
  no scheme separator, whitespace, control or binary byte can occur; it has no leading or
  trailing `/`, no `//` and no `..`. `knownMask` is never zero.
- Entries are validated by the structural rules above; payload exclusion is this closed
  grammar, not a substring scan.

`tools/availabilityindexgen` reads zero or more derived statement files (JSON,
`entries[].{kind,identity,cells}`, a cell left out being unknown, one file per feed
merges by identity and two files stating one cell conflict), records only each file's
SHA-256, and writes `internal/availabilityindex/embedded/registry.v1` with a
`registry.v1.sha256` sidecar, printing entry count, exact bytes and digest. It fails on
either ceiling and never truncates. `just availability-index-gen` runs it alone; `just
gen-check` (through `go generate`) verifies the committed registry and its digest and never
rewrites it.

## From the upstream feeds to statements

`just availability-index-refresh` runs the whole path. `tools/availabilityfeeds` downloads
Homebrew's `formula.jws.json` and `cask.jws.json`, checks each signature against the Homebrew
public key pinned in `internal/homebrewapi`, and writes the two statement files in a temporary
directory. Nothing else of a feed is kept.

What the check proves: Homebrew's key signed exactly these bytes, so neither the network nor the
host that serves them can alter an answer. It does not prove when they were signed. The feeds carry
no date, so `sourceAsOf` is the older `Last-Modified` of the two responses, which rests on TLS
alone. The converter refuses a feed that is more than seven days old or dated in the future.

| Package | Cell | Answer |
| --- | --- | --- |
| Formula | macOS | `bottle` if there is one for that architecture, built for any macOS release, or one marked `all`. Homebrew uses a bottle of an older release on a newer macOS. |
| Formula | Linux | `bottle` if there is one for that architecture, or one marked `all`. |
| Cask | macOS | `no-bottle`: a cask is never a bottle. |
| Cask | Linux | `hard-refused` unless the feed lists that system among the cask's supported platforms, and `no-bottle` if it does. |

Every other formula cell is `no-bottle`. The answer covers the newest macOS release. An older one
may have no bottle, because Homebrew never uses a bottle built for a newer release.

A feed whose shape has changed stops the converter. It refuses a package without the fields it
reads, a formula whose own bottle flag contradicts its list of bottles, and a Linux architecture it
does not know. The scheduled publisher also refuses a list that lost more than a tenth of its packages.

On 2026-12-23 the feeds held 8,802 formulae and 7,974 casks. The registry was 399,450 bytes, or
about 85 KB compressed.

## Startup publication

At startup the control plane publishes the embedded registry once per digest and freshness state
through the existing baseline tables (generator format `brewmdm-availability-index/1`), so the
authenticated availability API answers from it with no network access and before any device has
reported: `GET /api/v1/catalogue/availability/package` returns the four cells of one formula or cask. `current` maps to the
baseline state `fresh` and `stale` to `stale`. An `expired` or `invalid` registry is logged and
not activated, so authoring reads `unknown`. A registry with no entries is reported at info as
"no availability data shipped"; a warning means shipped data can no longer be used. A bare entry identity maps to `homebrew/core/<name>`
(formula) or `homebrew/cask/<name>` (cask); an identity of any other shape is skipped. The registry
holds no Homebrew bottle tag, so a bottle cell stores a placeholder (`embedded-index`) that no read
reports and reconciliation never compares. A device that reports no bottle does not dispute such a
cell: an agent recognises one bottle tag for each platform, so it reports no bottle on any other
macOS release and for a bottle that fits every system. A device that reports a bottle the list lacks
is a disagreement. Authoring
reads apply the freshness policy every time: the state is recomputed from `sourceAsOf`, and past
the expiry threshold every package answer reads `unknown`. The baseline status read (`GET /api/v1/catalogue/availability/baseline`) reports `embedded`,
`ageSeconds` and a freshness state recomputed from `sourceAsOf` at read time, and the System page
shows them.
