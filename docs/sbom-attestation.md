---
kind: reference
reader: integrator
---

# SBOM attestation and export contract

Status: frozen for the first implementation. Schema fragment 127 and all SBOM
code must conform to this contract. A change to a value identified below as exact is a contract
change, not an implementation detail.

## Meaning and boundary

A BrewMDM SBOM attestation means:

> The identified BrewMDM instance generated the enclosed standards-conformant SBOM from the
> identified fixed database snapshot, using only the inventory evidence and licence evidence named
> by the document, subject to the disclosed bound and omissions.

It does not mean that the packages are safe, approved by policy, currently installed, or observed at
the time the export was generated. `generatedAt` is when the export bytes were made.
`sourceCollectionTime` is when the endpoint collected the latest accepted current observation named
by the selected inventory head; it expresses document currency. `contentCollectionTime` is when the
endpoint collected the content-bearing observation from which current packages are projected. On an
advanced-unchanged observation these times and observation IDs differ even though package content
does not. `sourceAt` is the database clock reading taken when the repeatable-read transaction
observes its MVCC snapshot. It identifies the database observation, not a global inventory cutoff.
These facts must never be substituted for one another. Document currency is expressed by
`sourceCollectionTime`, not generation or content-collection time.

The SBOM authority is outbound evidence authority only. It must not sign a policy, command,
endpoint update, enrollment statement, or any other document type. The policy authority must not
sign an SBOM or SBOM verifier metadata.

This contract does not authorize OpenBao, Secure Enclave, a new privileged process, or any host or
deployment mutation.

## Formats and artifact bundle

The only format identifiers in version 1 are:

| Identifier | SBOM bytes | Media type |
|---|---|---|
| `cyclonedx-1.7-json` | CycloneDX 1.7 JSON | `application/vnd.cyclonedx+json` |
| `spdx-3.0.1-jsonld` | SPDX 3.0.1 JSON-LD | `application/ld+json` |

An export artifact is a ZIP bundle containing exactly these files, in this lexical order:

1. `attestation.json`
2. `sbom.json`
3. `verifier-metadata.json`

The ZIP uses the Store method, no archive comment or extra fields, fixed file mode `0644`, and the
earliest ZIP timestamp (`1980-01-01T00:00:00Z`) for every entry. Entry names are ASCII and no entry
is encrypted. These rules make ZIP encoding reproducible when its three entry byte strings are
identical; production exports still vary as specified by the determinism boundary below. The
independently validated SBOM is `sbom.json`; the ZIP itself is not presented to a standard SBOM
validator.

`attestation.json` and `verifier-metadata.json` use RFC 8785 JSON Canonicalization Scheme (JCS).
Their stored bytes are their canonical bytes. Unknown members are rejected in schema version 1.

CycloneDX `sbom.json` is JCS-canonical JSON with exact top-level values
`bomFormat: "CycloneDX"`, `specVersion: "1.7"`, and
`$schema: "http://cyclonedx.org/schema/bom-1.7.schema.json"`. The BOM-level `signature` member is
omitted. CycloneDX defines that member as an enveloped JSON Signature Format signature; it does not
represent the separately domain-framed signature defined here. Populating both would create two
different signature meanings over one BOM.

SPDX `sbom.json` is the SPDX 3.0.1 canonical JSON serialization: UTF-8 RFC 8259 JSON, no line
breaks or whitespace outside strings, unique ASCII member names ordered by name, lowercase
literals, base-10 integers without leading zeroes, and the escaping rules in the SPDX 3.0.1
serialization specification. It has exactly this top-level global context reference and no local or
replacement context:

```json
"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
```

`documentLength` is the byte length of canonical `sbom.json`. `documentSha256` is lowercase hex
SHA-256 of those exact bytes. The signature commits to both.

## Independent key custody

The SBOM authority has its own randomly generated UUID `authorityId` and monotonically increasing
positive `epoch`. There is at most one active signing epoch. Each signing key is generated directly
from the operating system CSPRNG as ECDSA P-256. It is never derived from a policy key, a policy
wrapping key, an earlier SBOM key, a password, or an instance identifier.

The persisted public key is the 65-byte uncompressed SEC 1 point (`0x04 || X || Y`). Its
`keyFingerprint` is lowercase hex SHA-256 of those 65 bytes. The private scalar is exactly 32 bytes
and is persisted only after AES-256-GCM wrapping with a fresh 12-byte random nonce and a 16-byte
authentication tag.

### Application wrapping-key boundary

SBOM custody has a dedicated application-injected `AttestationWrappingKeyProvider`. It is not the
policy `WrappingKeyProvider`, an OpenBao client, or an alias to either. The provider exposes one
immutable, non-secret `sourceId` for the lifetime of an authority and the fixed reference namespace
`brewmdm.sbom-attestation/1/`. Its semantic operations are:

- `SourceID`: return that stable source identifier;
- `Active`: return an opaque non-empty wrapping-key reference and exactly 32 bytes of independently
  provisioned active material;
- `Lookup(reference)`: return the historical 32-byte material for that exact reference.

`sourceId` is a lowercase hyphenated UUID string. The SBOM source and its secret-material store are
provisioned independently from the policy source for their whole lifetimes, not merely while both
active values happen to differ. `sourceId` is persisted on the authority and cannot change. Every
active and historical reference begins with the
SBOM namespace, is UTF-8 and 1 to 255 bytes, is immutable for a sealed value, and is persisted with
the ciphertext and its `sourceId`. The provider must retain lookup by every referenced historical
value until that value has been transactionally rewrapped. A policy reference, policy source ID, or
reference outside the SBOM namespace is rejected before lookup.

The reference and source ID are custody metadata, not secret material. Wrapping material is never
persisted in the database, source, arguments, URLs, logs, audit data, artifacts, or verifier
metadata. It is held only long enough to wrap or unwrap, copied defensively, and zeroed afterward.

Application construction fails closed if the SBOM and policy providers are the same provider, their
active references are equal, or their active 32-byte values compare equal. A failed comparison or
provider lookup makes attestation unavailable; it never falls back to a policy key. These active
comparisons are defense in depth. They do not establish independence; the lifetime source,
namespace, and historical-reference rules above do.

The exact AES-GCM additional authenticated data is the concatenation of these ordered
length-prefixed fields:

1. ASCII `brewmdm.sbom-attestation-root/v1`
2. raw 16-byte instance UUID
3. raw 16-byte authority UUID
4. epoch as unsigned 64-bit big-endian
5. source ID as UTF-8
6. wrapping-key reference as UTF-8

For every field, `LP32(value) = uint32_be(byte_length(value)) || value`. The complete AAD is
`LP32(field1) || ... || LP32(field6)`. No terminator or other separator is present.

Unwrap must rederive the public key and compare both public key and fingerprint with the persisted
values in constant time. Any malformed material, missing historical wrapping reference, GCM error,
or mismatch is one closed `attestation unavailable` result and produces no partial artifact.

Wrapping-key rotation and signing-key rotation are distinct. Rotating wrapping material either keeps
every old reference resolvable or transactionally rewraps every affected private key before the old
reference is removed. Rewrapping does not change the signing epoch, public key, or fingerprint.

## Signing epochs and rotation history

An epoch row has `active` or `retired` state, `activatedAt`, and nullable `retiredAt`. Exactly one row
is active after authority initialization; `retiredAt` is absent exactly for that row. Epochs increase
by one without reuse. Public key, fingerprint, authority, instance, and epoch are immutable.

Signing-key rotation is one serialized transaction:

1. lock the authority and active epoch;
2. generate and wrap epoch `current + 1`;
3. insert the successor with `activatedAt` from the database clock;
4. retire the predecessor with the same database time;
5. select the successor as active and commit.

An export locks its selected active epoch until its artifact and audit receipt commit, so an artifact
cannot straddle rotation. Only after that lock succeeds does the export obtain `generatedAt` from
the database clock; it rejects a value earlier than `sourceAt` or the epoch's `activatedAt`. A
verifier accepts a signature from an epoch only when `generatedAt >= activatedAt` and, for a retired
epoch, `generatedAt < retiredAt`.

Retired public keys and their activation/retirement history are never deleted or renumbered. They
remain in verifier metadata so artifacts generated before rotation remain verifiable. Retired private
keys may be cryptographically destroyed only after no retained server artifact can require signing
or re-issuance; verification never requires private material. Destruction does not remove public
history.

The overlap is a verifier overlap, not simultaneous signing authority: verifier metadata carries the
active key and every retired predecessor, while new artifacts use only the one active key.

## Exact signed bytes and signature

Attestation version 1 signs these ordered fields:

1. ASCII `brewmdm.sbom-attestation`
2. one byte `0x01`
3. raw 16-byte instance UUID
4. raw 16-byte authority UUID
5. raw 16-byte artifact UUID
6. the exact ASCII format identifier from the formats table
7. signing epoch as unsigned 64-bit big-endian
8. `sourceAt` Unix seconds as unsigned 64-bit big-endian
9. `sourceAt` nanoseconds within the second as unsigned 32-bit big-endian
10. `generatedAt` Unix seconds as unsigned 64-bit big-endian
11. `generatedAt` nanoseconds within the second as unsigned 32-bit big-endian
12. maximum component count as unsigned 64-bit big-endian
13. emitted component count as unsigned 64-bit big-endian
14. one byte truncation flag, exactly `0x00` or `0x01`
15. canonical `sbom.json` byte length as unsigned 64-bit big-endian
16. raw 32-byte SHA-256 of canonical `sbom.json`
17. raw 32-byte SHA-256 of canonical `verifier-metadata.json`

Each is framed with the same `LP32` definition above, including the fixed-width integers and
one-byte fields. The signed bytes are `LP32(field1) || ... || LP32(field17)`.

The signing operation is ECDSA P-256 over SHA-256 of the complete framed bytes. `s` is normalized to
low-S. The signature encoding is IEEE P1363 `r || s`: two fixed-width, unsigned, 32-byte big-endian
integers, exactly 64 bytes total. `attestation.json` encodes it as unpadded base64url. ASN.1 DER is
not accepted.

`attestation.json` schema version 1 contains all human-readable counterparts of the signed fields,
`keyFingerprint`, `signatureAlgorithm: "ECDSA-P256-SHA256"`,
`signatureEncoding: "P1363-base64url"`, and `signature`. It also contains the export scope and
provenance/omission summary described below. Those additional values are already committed through
the SBOM digest when represented in the SBOM and must agree byte-for-byte or numerically with the
SBOM. A verifier rejects disagreement.

The exact schema-version-1 member set is:

| Member | Type and value |
|---|---|
| `schemaVersion` | integer `1` |
| `type` | string `brewmdm.sbom-attestation` |
| `instanceId`, `authorityId`, `artifactId` | lowercase hyphenated UUID strings |
| `format` | one exact identifier from the formats table |
| `signingEpoch` | positive JSON integer |
| `sourceAt`, `generatedAt` | canonical UTC RFC 3339 timestamps with nanoseconds retained and `Z` suffix |
| `maximumComponents`, `componentCount` | non-negative JSON integers |
| `truncated` | JSON boolean |
| `documentLength` | positive JSON integer |
| `documentSha256`, `verifierMetadataSha256`, `keyFingerprint` | 64-character lowercase hex strings |
| `scope` | the exact scope object below |
| `provenanceSummary` | the exact summary object below |
| `inventorySelections` | the exact per-device provenance array below |
| `signatureAlgorithm` | string `ECDSA-P256-SHA256` |
| `signatureEncoding` | string `P1363-base64url` |
| `signature` | unpadded base64url encoding of exactly 64 bytes |

Device scope is exactly `{"type":"device","deviceId":"<uuid>"}`. Fleet scope is exactly
`{"type":"fleet"}`. The summary has exactly these integer or nullable timestamp members:

```json
{
  "devicesInScope": 0,
  "devicesRepresented": 0,
  "devicesOmittedNoSnapshot": 0,
  "componentsOmittedRequiredEvidence": 0,
  "purlsOmittedUnmappable": 0,
  "licencesNoAssertion": 0,
  "sourceCollectionTimeEarliest": null,
  "sourceCollectionTimeLatest": null
}
```

Non-null summary times use the same canonical timestamp representation. They are the earliest and
latest source collection times across `inventorySelections`, including a represented device with
zero packages. For device scope the two summary times are equal. A count is never omitted merely
because it is zero.

`inventorySelections` has one entry for every represented device, ordered by device UUID. Its exact
entry shape is:

```json
{
  "deviceId": "<uuid>",
  "inventoryHeadObservationId": "<uuid>",
  "inventoryContentObservationId": "<uuid>",
  "sourceCollectionTime": "<timestamp>",
  "contentCollectionTime": "<timestamp>",
  "evidenceDigest": "<lowercase-hex-sha256>",
  "evidenceContentHash": "<stored-string>",
  "evidenceContentHashAlgorithm": "<stored-algorithm-or-brewmdm-content-hash>"
}
```

It is present even when the selected projection has zero packages, so provenance is not lost merely
because there is no component on which to repeat it.

The exact ZIP digest is separate evidence: `bundleSha256` is lowercase hex SHA-256 of the completed
ZIP bytes and is persisted on the artifact and its audit receipt. It is not signed because placing a
bundle digest inside the bundle would be circular. `documentSha256`, signed framing, and the
verifier-metadata digest provide offline content integrity.

## Fixed-snapshot, bounded export

Both device and fleet exports reuse the materialized audit-export discipline: one artifact and one
payload-free bulk-read receipt commit atomically, with exact applied scope, requesting actor, bound,
count, truncation, digests, and times. SBOM export must not create an unrelated streaming path.

The export uses one repeatable-read transaction and the following order:

1. establish the MVCC snapshot and obtain `sourceAt` from the database clock;
2. resolve scope from `managed_endpoints` in that same snapshot;
3. select both authoritative IDs from `device_homebrew_inventory_heads` for each in-scope device:
   `observation_id` names the latest accepted current observation and `history_observation_id` names
   the content-bearing snapshot/projection; join current packages on
   `(device_id, observation_id) = (head.device_id, head.history_observation_id)`;
4. join `homebrew_inventory_observations` once on `head.observation_id` for current-observation
   currency and once on `head.history_observation_id` for content evidence;
5. lock the one active attestation epoch;
6. obtain `generatedAt` from the database clock and require
   `generatedAt >= sourceAt` and `generatedAt >= activatedAt`;
7. materialize, validate, sign, and atomically persist the artifact and receipt.

Fleet scope is exactly every `managed_endpoints` row whose status is `active` in that MVCC snapshot.
Device scope is exactly the requested endpoint if its row is `active` in that snapshot. Revoked and
all other non-active endpoints are excluded; a device-scope request for one fails without reading its
inventory. Fleet export discloses the count of active in-scope devices for which no head was
available; it never invents an empty inventory for them. A device export with no head fails as
unavailable.

No `accepted_at <= sourceAt` or `collected_at <= sourceAt` predicate is applied. `sourceAt` records
when the database state was observed; it does not choose a historical head. The selected head's two
observation IDs, both joined observation rows, and the current-package rows visible under the same
repeatable-read snapshot are the authoritative MVCC evidence. An advanced-unchanged inventory is
included: its `head.observation_id` advances while `head.history_observation_id` and current-package
observation IDs remain on the content-bearing projection.

For each device, `inventoryHeadObservationId` is exactly `head.observation_id` and identifies the
latest accepted current observation. Its joined observation `collected_at` is
`sourceCollectionTime`, which is the currency shown to a recipient. `inventoryContentObservationId`
is exactly `head.history_observation_id` and identifies the content-bearing snapshot/projection. Its
joined observation supplies `evidenceDigest`, `evidenceContentHash`, and `contentCollectionTime`;
these values are never taken from the later unchanged observation. `evidenceDigest` is lowercase
hex of the exact stored 32-byte SHA-256 digest of the accepted raw inventory payload.
`evidenceContentHash` is the exact endpoint-supplied `content_hash` string on the content
observation. Every current-package row must carry that same content observation ID. Missing or
inconsistent joins fail closed rather than silently dropping the device.

Artifact provenance persists both IDs and both collection times for every represented device. The
payload-free audit receipt persists an ordered selection list whose exact entry shape is
`{"deviceId":"<uuid>","inventoryHeadObservationId":"<uuid>","inventoryContentObservationId":"<uuid>"}`.
This list is evidence of which MVCC projections were exported; it carries no package payload.

No device's packages are blended across snapshots. The stable component ordering key is exactly
device UUID, package kind, `tap_key`, token, emitted installed version, and installed-version
subindex. The final two terms apply when a formula has multiple installed-version records; subindex
is the zero-based evidence-array position and disambiguates repeated version strings. A cask or
single-version formula uses subindex zero. When installed version is absent, the comparison value is
the empty string solely for ordering; it never causes an empty version to be emitted in the SBOM.
There is no package row ID and no ordering rule may assume one. The query reads at most
`maximumComponents + 1`; version 1 fixes `maximumComponents` at 10,000. The extra row is used only to
set `truncated`; at most 10,000 components are emitted. There is no implicit next page. A truncated
artifact is a truthful bounded prefix of one fixed snapshot, not a complete fleet assertion.

The artifact, signature, verifier metadata, and audit receipt are committed in the same transaction.
Nothing is returned if validation, signing, persistence, or receipt insertion fails. Server-side
artifact expiry does not expire an already downloaded signature or its public verification history.

The SBOM and `attestation.json` both disclose:

- scope type (`device` or `fleet`) and device UUID for device scope;
- `sourceAt`, `generatedAt`, `maximumComponents`, `componentCount`, and `truncated`;
- number of in-scope devices, devices represented, and devices omitted for no accepted snapshot;
- earliest and latest `sourceCollectionTime` among represented-device inventory selections;
- counts of components omitted for missing schema-required evidence, PURLs omitted as unmappable,
  and licence assertions represented as no assertion.

The receipt additionally persists artifact UUID, requester UUID, format identifier, signing epoch,
key fingerprint, `documentSha256`, verifier-metadata digest, `bundleSha256`, and the exact scope. It
contains no private key, wrapping reference, wrapping material, or package payload.

## Field provenance and unknown values

Every emitted component originates in one selected content-bearing inventory projection. Every
component carries, using the mappings below, the device UUID, both inventory observation IDs,
package kind, tap, token, the content observation's evidence digest and content hash exactly as
received, and both collection times. If the
stored evidence does not name the content-hash algorithm, the export labels it
`brewmdm-content-hash`; it must not call it SHA-256 by inference.

CycloneDX uses `metadata.properties` for export-level facts and component `properties` for the
source facts. Property names are the lower-camel-case fact names above prefixed with
`brewmdm:` (for example `brewmdm:sourceCollectionTime`). SPDX represents the same facts as
`Annotation` elements whose `subject` is the SBOM or package, whose `contentType` is
`application/json`, and whose `statement` is a JCS object with exactly those `brewmdm:*` names.
These are schema-native containers; SPDX does not add a second JSON-LD context.

The exact export-level property names are `brewmdm:scopeType`, `brewmdm:scopeDeviceId` (device scope
only), `brewmdm:sourceAt`, `brewmdm:generatedAt`, `brewmdm:maximumComponents`,
`brewmdm:componentCount`, `brewmdm:truncated`, and every member of `provenanceSummary` prefixed with
`brewmdm:`. It also includes `brewmdm:inventorySelections`: CycloneDX stores the JCS array as the
property string value, while SPDX stores the array as its JSON value in the SBOM annotation
statement. The exact per-component names are `brewmdm:deviceId`,
`brewmdm:inventoryHeadObservationId`, `brewmdm:inventoryContentObservationId`,
`brewmdm:packageKind`, `brewmdm:tap`, `brewmdm:token`, `brewmdm:evidenceDigest`,
`brewmdm:evidenceContentHash`, `brewmdm:evidenceContentHashAlgorithm`,
`brewmdm:sourceCollectionTime`, and `brewmdm:contentCollectionTime`. CycloneDX property values are
strings: integers use base-10 without leading zeroes and booleans use lowercase `true` or `false`.
SPDX annotation statement values retain their JSON string, integer, boolean, or null type.

Generated time appears in CycloneDX `metadata.timestamp` and SPDX `CreationInfo.created`, and is
also labelled `brewmdm:generatedAt`. It is never used as source collection time. A device document
has one prominent `brewmdm:sourceCollectionTime`. A fleet document prominently carries
`brewmdm:sourceCollectionTimeEarliest` and `brewmdm:sourceCollectionTimeLatest`, and every component
has its own source and content collection time. Source collection time always comes from the latest
head observation; content collection time always comes from the history observation that backs the
current-package rows.

Package name, installed version, kind, tap, and token are copied from the selected evidence without
guessing. Tap and token are always retained in the provenance properties/annotation even when also
represented in another standard field.

A Package URL is emitted only when package kind, tap, token, and installed version are all present
and pass the Package URL `brew` type normalization rules. The tap is the lowercased namespace, token
is the lowercased name, and installed version is the version. `@` in a token is percent-encoded as
required. The `repository_url` qualifier is included only when that exact repository URL is held as
evidence; it is never constructed from the tap name. If any required input is absent or invalid,
PURL is omitted and the omission counter increases. This rule applies equally to formulae and casks.

Licence handling is per package:

- a retained, source-linked licence expression is emitted only if it parses as a valid SPDX
  expression;
- cask licence evidence is not inferred from a formula, token, tap, homepage, or current upstream
  metadata; without retained cask-specific evidence its licence is no assertion;
- CycloneDX omits the component `licenses` member when there is no retained valid licence evidence
  and increments `licencesNoAssertion`; CycloneDX 1.7 has no standard `NOASSERTION` SPDX expression,
  and a present licence choice must instead contain a valid SPDX identifier/expression or a retained
  named licence;
- SPDX uses the 3.0.1 `NoAssertionLicense` individual for its declared- and concluded-licence
  relationships when there is no retained valid licence evidence, and increments
  `licencesNoAssertion`;
- `None`/`NoneLicense` is used only when evidence affirmatively says no licence exists. It is not a
  synonym for unknown.

Optional values without evidence are omitted. A schema-required value uses the format's explicit
no-assertion individual only where that property permits it. It is never filled with an empty
string, a plausible vendor, a guessed URL, the control-plane generation time, or a value copied from
another package. If a mandatory property permits neither omission nor the format's no-assertion
value, that component is omitted and counted. If omitting it would leave no conformant SBOM, export
fails closed; it does not emit an invalid document. The export transaction is rolled back first.
Then a separate transaction commits the payload-free audit event
`sbom.export.unsupported_evidence` before the request returns. That event contains only requester
UUID, format, exact device/fleet scope, `reasonCode: "required-evidence-unavailable"`, affected
component count, and occurrence time. It contains no package identity, inventory payload, evidence
content, private material, or wrapping metadata. Failure to commit this independent failure event
returns `unavailable`; it never revives or partially commits the export.

## Verifier metadata and capabilities

`verifier-metadata.json` schema version 1 contains:

- `type: "brewmdm.sbom-verifier-metadata"`, instance UUID, authority UUID, and metadata generation
  time;
- `signatureAlgorithm: "ECDSA-P256-SHA256"`, `signatureEncoding: "P1363-base64url"`, and
  `keyFingerprintAlgorithm: "SHA-256-SEC1-uncompressed"`;
- every epoch through the signing epoch, ordered numerically, with state, activation/retirement
  times, uncompressed public key as unpadded base64url, and lowercase hex fingerprint.

Its exact member shape is:

```json
{
  "schemaVersion": 1,
  "type": "brewmdm.sbom-verifier-metadata",
  "instanceId": "<uuid>",
  "authorityId": "<uuid>",
  "generatedAt": "<timestamp>",
  "signatureAlgorithm": "ECDSA-P256-SHA256",
  "signatureEncoding": "P1363-base64url",
  "keyFingerprintAlgorithm": "SHA-256-SEC1-uncompressed",
  "epochs": [
    {
      "epoch": 1,
      "state": "active",
      "activatedAt": "<timestamp>",
      "retiredAt": null,
      "publicKey": "<unpadded-base64url-65-bytes>",
      "keyFingerprint": "<lowercase-hex-sha256>"
    }
  ]
}
```

UUID and timestamp lexical rules are the same as `attestation.json`. A retired entry has a non-null
`retiredAt`; only the final entry may be active. The bundled metadata's `generatedAt` equals the
artifact `generatedAt`.

The exact metadata used by an artifact is bundled with it and its digest is in the signed frame.
The same metadata model is independently exportable as a standalone canonical JSON file. A
recipient can acquire that file through a separate channel, pin the instance UUID, authority UUID,
and a trusted key fingerprint, and thereafter verify bundles without network access or a running
control plane. `verifier-metadata.json` may also be extracted from any bundle and carried as the
standalone file; it has no artifact-specific dependency. The bundled copy supplies convenience and
completeness; it is not by itself a trust anchor. A self-contained signature proves integrity and
key possession, not who should be trusted.

The exact application capabilities are `sbom.export` and `sbom.verifier-metadata.export`. Neither is
implied by, implies, or is accepted in place of any `policy.*` capability. Authorization is checked
against current server-side role state both when creating and when downloading a retained artifact.
Each operation is audited as a bulk read with its dedicated capability and scope. The implementation
must not route SBOM export through `audit.export` merely because it reuses audit-export mechanics.

## Offline verification procedure

An offline verifier performs all steps and fails on the first error:

1. Reject a bundle with missing, extra, duplicate, encrypted, reordered, or nonconforming ZIP
   entries.
2. Parse `attestation.json` and both metadata documents strictly: duplicate or unknown members,
   invalid UTF-8, noncanonical bytes, or trailing data fail.
3. Independently establish trust in a standalone verifier-metadata file and pin its instance,
   authority, and at least one expected key fingerprint. The transport used to obtain that trust
   anchor is outside this signature's claim.
4. Match the bundle's instance/authority and signing epoch to the independently trusted history.
   Recompute lowercase hex SHA-256 of the selected epoch's exact 65-byte uncompressed public key;
   require it to equal that epoch's metadata fingerprint and `attestation.json.keyFingerprint`, and
   require the bundled and independently obtained public-key bytes and fingerprints to be identical.
   A newer independent metadata file may contain later epochs; it need not have the same
   whole-document digest as the bundled snapshot.
5. Recompute SHA-256 of canonical bundled `verifier-metadata.json` and compare it with the signed
   metadata digest. Recompute `documentLength` and `documentSha256` over exact `sbom.json`.
6. Reconstruct all 17 length-prefixed fields exactly, hash them with SHA-256, decode the 64-byte
   P1363 signature, enforce low-S, and verify ECDSA P-256 with the matched public key.
7. Require the signing epoch to have been active at `generatedAt` under the metadata timeline.
8. Validate the SBOM as described below. Require its format, scope, times, bound, count, truncation,
   provenance, and omission summary to agree with `attestation.json`.
9. Report collection time or its fleet range as document currency. Report `generatedAt` separately.
   If `truncated` is true, state that the artifact is incomplete.

No verification step calls the control plane, resolves an online key, or trusts the ZIP transport.

## Validation gates

Validation occurs before signing and before persistence. Runtime and CI read only these
repository-vendored files; validation never resolves a network schema, context, ontology, or mutable
validator tag:

| Contract input | Repository path |
|---|---|
| CycloneDX 1.7 schema | `internal/sbom/validation/vendor/cyclonedx/1.7/bom-1.7.schema.json` |
| CycloneDX cryptography definitions | `internal/sbom/validation/vendor/cyclonedx/1.7/cryptography-defs.schema.json` |
| CycloneDX JSF definitions | `internal/sbom/validation/vendor/cyclonedx/1.7/jsf-0.82.schema.json` |
| CycloneDX SPDX licence schema | `internal/sbom/validation/vendor/cyclonedx/1.7/spdx.schema.json` |
| SPDX 3.0.1 JSON schema | `internal/sbom/validation/vendor/spdx/3.0.1/spdx-json-schema.json` |
| SPDX 3.0.1 global context | `internal/sbom/validation/vendor/spdx/3.0.1/spdx-context.jsonld` |
| SPDX 3.0.1 ontology and SHACL shapes | `internal/sbom/validation/vendor/spdx/3.0.1/spdx-model.ttl` |

`internal/sbom/validation/vendor/SHA256SUMS` lists the lowercase SHA-256 and relative path of every
vendored file, sorted by path. The complete gate recomputes and checks it before validation.
`internal/sbom/validation/VALIDATORS.lock` fixes SPDX Java Library `2.0.4`,
Apache Jena SHACL `6.1.0`, Temurin JDK `21.0.8+9`, and the executable artifacts by immutable content
digest. SPDX
tools-java establishes the published JSON Schema and `doc.verify` object-model checks only; it does
not establish OWL or SHACL conformance. Apache Jena establishes the semantic SHACL property against
the vendored SPDX model. The JDK establishes no conformance property by itself. Runtime validation
code and CI adapters are tested against those locked versions. Changing a vendored byte, checksum,
validator version, or digest is an explicit reviewed contract/toolchain update; `latest`, `current`,
version ranges, and network-fetched acceptance are forbidden.

CycloneDX output must validate as CycloneDX 1.7 JSON against the published
`bom-1.7.schema.json` vendored above. The server runs that validation itself, offline, and asserts
every `format` the schema names. No external CycloneDX tool is used. Because the BOM-level JSF member
is absent, the separate BrewMDM attestation is tested with the offline procedure above.

SPDX output must use the global 3.0.1 context and pass both official conformance layers:

1. structural validation against `https://spdx.org/schema/3.0.1/spdx-json-schema.json`;
2. semantic validation against `https://spdx.org/rdf/3.0.1/spdx-model.ttl`, including its SHACL
   shape restrictions.

JSON-schema success alone is not SPDX success. The gate retains the locked SPDX Java Library `2.0.4`
for JSON Schema and object-model verification, then runs Apache Jena SHACL `6.1.0` with the vendored
context, ontology, and SHACL shapes. It has no network fallback. A conforming result must explicitly
report `sh:conforms true`; a non-conforming fixture must explicitly report `sh:conforms false` and at
least one `sh:ValidationResult`. Process exit alone is not treated as conformance.
The adapter embeds the vendored JSON-LD context before RDF loading, loads the actual data graph
together with the authentic ontology, and derives explicit `sh:targetClass` statements for exactly
the model's 52 class node shapes. A shape-count drift, empty data graph, missing report, multiple
conformance values, or zero-exit violation report fails closed. Production and CI provision the same
checksum-locked tools at build or job setup; export validation itself performs no download.
Tests cover both formats, device and fleet scopes, the 10,000-plus-one truncation edge,
generated-versus-collected time, unknown licence, cask licence non-fabrication, valid and unmappable
PURL, rotation before/after artifacts, independently obtained metadata, signature tampering,
document tampering, and failure of
artifact persistence when the audit receipt cannot commit.

### Determinism boundary

Production artifacts intentionally vary. Production generates a fresh random artifact UUID, reads
times from the database, uses an operating-system CSPRNG for ECDSA nonces, and never injects a
deterministic signer. Therefore two valid exports of unchanged inventory are not required to have
identical signatures or ZIP digests.

Determinism is proved only with fixed fixtures. Tests inject fixed instance, authority, artifact and
observation UUIDs, fixed database times, fixed evidence rows, and a test-only deterministic P-256
signer. That signer is package-private test code, cannot be selected by production construction or
configuration, and never supplies production key material. For each format and scope, fixtures pin
the exact canonical `sbom.json`, `attestation.json`, `verifier-metadata.json`, stored ZIP bytes, and
their SHA-256 digests. Repeating a fixed fixture must reproduce those exact bytes; production
randomness is tested separately to prevent accidental use of the deterministic signer.

## Implementation exclusions

This contract deliberately defines no migration DDL, Go API, HTTP route, environment-variable
example, UI, role grant, deployment action, OpenBao path, Secure Enclave path, or policy-authority
change. Those are implementation work after this document is frozen. They may choose ordinary
internal names, but may not change the trust meaning, exact identifiers, framing, encodings,
canonicalization, capability names, validation requirements, or evidence rules above.
