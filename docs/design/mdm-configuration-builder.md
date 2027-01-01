# MDM configuration builder: frozen contract

Status: **contract frozen** as `brewmdm.mdm-builder/v1` for BMC-0181.01 (schema-driven profile and
declaration builder). The freeze covers
the UI contract, the generated schema catalogue, its descriptor shape and the two read routes that
serve it. This contract was frozen before the builder shipped.

In **Configuration > Profiles and declarations**, choose **New configuration** or open a configuration and choose
**Edit** where available. See the [Apple configuration guide](../guide/apple-configuration/index.md).

A change to the shape (sections 3 and 6) is a new format version (`brewmdm.mdm-builder/v2`), except
the additive `group` and `recursesTo` members kept inside v1 (see "Picker group" and "Recursive keys" in
section 2); a change
to the generated facts (sections 2, 4 and 5) is a reviewed golden diff. Either way, update this
document, then rewrite the goldens with `-update-builder-golden` (section 7). Section 7 lists what the
tests pin: every member of every type and key except `title` and `help` (the dependants golden also
pins the type title of the 31 dependant schemas). Otherwise those two are prose and are held only by
`just gen-check`, which proves the committed catalogue is what the pinned schema
generates but would accept a generator change that alters them.

## 1. UI contract

The UI contract is a design mock. It is not kept in this repository.

The mock's assumptions note lists twelve backend gaps (A1 to A12). This freeze delivers **A9** (per-key
schema facts served from the generated support table, never hand-written). The others stay open and
each needs its own task: A1 fleet-group targeting, A2 the combined library read, A3 revision diff, A4
dependency read, A5 pre-publish preview, A6 audited override of unknown targets, A7 raw upload as
"Import a profile", A8 withdraw from all targets, A10 custom predicates stay behind the kill switch,
A11 per-device effective configuration with source, A12 error copy for code-requirement and
enum-floor refusals.

## 2. Catalogue

`tools/mdmschemagen` writes `internal/mdm/schema/builder_catalogue_generated.json` from the pinned
Apple Release-v27.3 commit in `AppleDeviceManagementRevision` on every `go generate`.
`just gen-check` refuses a stale copy. The binary embeds it. The file is indented
one member per line so a schema bump or generator change reviews as a line diff.

- The catalogue lists public declaration types and profile payload schemas with their public keys.
  The common DeclarationBase envelope (declaration type `any`) is omitted. Apple's [27.3 Siri
  schema][release-siri] marks `AllowAutomaticNotes` and `AllowLiveRewind` as beta-only, so generation
  omits them from the builder and validation tables. The save routes and `schema.ValidateKey`
  decide which of the remaining keys a target can receive.
- A type's key is `(family, schema)`. `family` is `declaration` or `profile`. `schema` is the Apple
  schema file stem, because several profile schemas share one payload type (the six
  `com.apple.MCX(...)` variants, two `com.apple.extensiblesso` schemas). `payloadType` is the wire
  type.
- `class` is `profile` for every profile schema, and for a declaration the Apple directory it sits
  in: `configuration`, `activation`, `asset` or `management`.
- Order is by family, then schema; keys within a type by `path`.

- **Picker group.** Every type carries `group`, the picker group of the frozen mock's step 1 (BMC-0401).
  The generator reads the checked-in table `tools/mdmschemagen/builder_groups.json`: a declaration
  configuration is placed by its schema file stem (Accounts, Network, Security, Software update, Services,
  Settings, Apps, or the explicit `Other` for a type the mock does not place); activations, assets and
  management declarations take their class group (Activations, Assets, Management); every profile payload
  is `Payloads by domain`. A configuration with no row stops generation, a row for a type the schema no
  longer has also stops it, and the runtime refuses a catalogue entry with a blank group. Adding the
  member to `BuilderType` and `BuilderTypeSummary` is additive inside v1 (the golden shape was rewritten);
  the console parsers ignore unknown members.

- **Recursive keys.** Apple describes a value that contains itself (a Safari bookmark inside a folder, a Home
  Screen page inside a folder) by reusing one node. The catalogue stops at that point and the key carries
  `recursesTo`, the path of the ancestor whose keys it repeats: that ancestor's children describe it at every
  depth (issue 1725). The member is optional and additive inside v1 (the golden shape was rewritten); the console
  form, the plist writer and the save validator all follow it.

The [27.3 release diff][release-diff] adds Battery Settings with `ShipMode`, bringing the
builder catalogue to 192 types and 3,302 keys. The coverage and value facts goldens record the
new type and key and the Exchange Graph value. Graph keeps the supplied protocol preference
order and requires 27.3 or later. The support tables preserve older Shared iPad Siri and
Extensible SSO eligibility while applying Apple's revised scopes and channels from 27.3.
These generated facts use the existing v1 descriptors.

The console picker also has a read-only **App settings** family from the
[reviewed community catalogue](../../tools/profilemanifests/NOTICE.md). It is separate from the
Apple API and its goldens. The app's preference domain and the manifest's platforms are
reference information, not validation rules or permission to publish.

## 3. Descriptor shape

Go types in `internal/mdm/schema/builder.go`; the generator and runtime are proved to produce
identical bytes.

`BuilderType` (one schema): `family`, `schema`, `payloadType`, `class`, `group`, `title` (Apple's schema
title), `help` (Apple's description), `support` (payload-level rows), optional `replacement`,
`fields`.

`BuilderField` (one key):

| Member | Meaning |
|---|---|
| `path` | Wire keys joined with `.`. Apple's structural segments are kept: a field with `arrayItem: true` is the element of its parent array, and an `ANY` segment is an arbitrary dictionary key. |
| `wireKey` | The key as sent. |
| `title`, `help` | Apple's title (the wire key when Apple gives none) and content text. |
| `valueType` | `string`, `boolean`, `integer`, `real`, `date`, `data`, `array`, `dictionary` or `any`. |
| `required` | Apple's presence is `required`. Required inside a group means required when the group is present. |
| `arrayItem` | Present and true only for an array element. |
| `default`, `range`, `minimum`, `maximum` | Apple's default, enumerated values and numeric bounds, omitted when absent. |
| `support` | Per-platform rows (below), already merged with the payload's rows the way `ValidateKey` sees them. |
| `replacement` | Apple's explicitly named successor (section 5), omitted when the wording is unrecognised or names none. |
| `recursesTo` | Path of the ancestor, of the same value kind, whose keys this value repeats. Omitted for every other key. |

`BuilderSupport` rows use the member names every named editor descriptor already uses (they mirror
`schema.Support`): `OS`, `Introduced`, `Deprecated`, `Removed`, `DeviceChannel`, `UserChannel`,
`UserEnrollmentMode`, `AllowedEnrollments`, `AllowedScopes`, `Supervised`, `RequiresADE`,
`SharedIPadMode`, `SharedIPadDeviceChannel`, `SharedIPadUserChannel`, `SharedIPadAllowedScopes`.
Absent metadata is omitted; an explicit `false` is kept. `SharedIPadAllowedScopes` absent means
"inherit the ordinary scopes"; an explicit empty list means "no scopes". `Introduced: "n/a"` means
unavailable on that OS. `AccessRight` is not part of the builder contract (it applies to commands).

## 4. Per-key support, supervision and the authority

- Each descriptor's support rows are compared with the exact `schema.Items` row for
  (family, canonical schema file stem, wire payload type, path). Generated validation items retain
  that schema identity; the former first-match divergence fixture is now empty.
- **Shared payload types.** `ValidateKey` accepts at most one optional canonical schema selector
  after the target. It must match the family and wire payload type exactly; empty, unknown,
  mismatched or multiple selectors refuse. This is an internal Go seam, not a builder V1 JSON change.
  Without a selector, all matching variants must agree on allow/refuse for the target/key. Mixed
  verdicts refuse as ambiguous, never first-match or OR-widening. All-refused calls still refuse;
  their diagnostic is the first refusal. Unambiguous calls keep their existing behaviour.
  Explicit selection pins MCX Mobility's user channel, TimeServer's 10.12.4 floor, WiFi's 10.9 floor
  and the distinct extensiblesso `TeamIdentifier` availability. A consumer that does not pass the
  selector may therefore refuse a builder-offered variant; this change does not wire consumers.
- **Supervision.** Apple states supervised-only in two ways. Profile keys use `Supervised: true`.
  Declarations use `AllowedEnrollments` that list `supervised` but neither `device` nor `user`. The
  console shows a key as supervised-only on an OS when either holds. That display is a hint:
  `ValidateKey` is the only authority and returns `ErrSupervisionRequired` (or
  `ErrKnownSupervisionRequired` when supervision is unknown) before anything is sent. The dependants
  golden derives its supervised-only lists by asking `ValidateKey`, not by re-deriving the rule.
- OS floor, channel, enrolment kinds and scopes come only from these rows. Client checks while typing
  are hints; the save routes validate again and decide.

## 5. Deprecation and replacement

- A key or payload is deprecated on an OS when that OS's row has `Deprecated` (the version).
  `Removed` is the version from which it is refused.
- `replacement` recognises Apple's explicit sentence
  ``Deprecated: use [the `<Key>` key in ]the declarative management `<type>` configuration.``
  and the same sentence beginning `Removed:` (whitespace normalised). For declaration keys it also
  recognises ``Deprecated: use the `<Key>` key.`` as a successor within that same declaration,
  including `intelligence.settings` / `AllowVisualIntelligenceSummary`. Generation fails if the
  named declaration or key is missing from the pinned schema. Profile-local wording is not guessed.
- This content correction keeps the V1 shape unchanged. At the pinned revision 468 keys are
  deprecated on some available OS; 45 carry structured replacements, up from 36. Restrictions
  (`com.apple.applicationaccess`) now cover 41 of 51 deprecated iOS/macOS keys, up from 33.
  The eight added restrictions references use `Removed:` software-update sentences. One
  payload-level reference (`com.apple.SoftwareUpdate`) is now parsed as well.
- The remaining ten restrictions cases are explicitly unparsed: `allowPhotoStream`,
  `allowVoiceDialing`, `forceDelayedAppSoftwareUpdates`, `forceITunesStorePasswordEntry` have no
  explicit successor sentence; `forceWiFiWhitelisting` says "Use `forceWiFiToAllowedNetworksOnly`
  instead" (profile-local wording outside the recognised grammar); and the array-element rows
  `allowListedAppBundleIDs.appAllowlistedBundleID`,
  `allowedExternalIntelligenceWorkspaceIDs.allowedWorkspaceID`,
  `blacklistedAppBundleIDs.appBlacklistedBundleID`, `blockedAppBundleIDs.appBlockedBundleID`,
  `whitelistedAppBundleIDs.appWhitelistedBundleID` have empty help, not a named successor.
- The deprecated-at-27 payloads `com.apple.mobiledevice.passwordpolicy`, `com.apple.dnsProxy.managed`,
  `com.apple.dnsSettings.managed`, `com.apple.relay.managed` have only descriptive root help with no
  named successor, so replacement remains absent. The other deprecated roots without a successor
  sentence are `com.apple.AIM.account`, `com.apple.AssetCache.managed`, `com.apple.ShareKitHelper`,
  `com.apple.apn.managed`, `com.apple.applicationaccess.new`,
  `com.apple.configurationprofile.identification`, `com.apple.dashboard`,
  `com.apple.ironwood.support`, `com.apple.jabber.account`, `com.apple.osxserver.account`,
  `com.apple.security.FDERecoveryRedirect`, `com.apple.sso`, `com.apple.systempreferences`,
  `com.apple.systemuiserver`. These cases preserve Apple's verbatim help; no inferred mapping is
  supplied. Other unsupported wording, such as "Deprecated. Use `LockScreenFootnote` instead.",
  remains absent too.

## 6. Routes

Mounted wherever MDM is configured (`newMDMBuilderConsoleRuntime`), documented in OpenAPI.

| Route | Response |
|---|---|
| `GET /api/v1/mdm/builder/types` | `BuilderCatalogue`: `format`, `appleRevision`, `types` (each a `BuilderTypeSummary`: a type without `fields`, plus `fieldCount`). About 120 KB. |
| `GET /api/v1/mdm/builder/types/{family}/{schema}` | `BuilderDescriptor`: `format`, `appleRevision`, `type` (a full `BuilderType`). The largest, `com.apple.vpn.managed`, is about 240 KB. |

- Authority: a browser session with the persisted `fleet.read` capability (owner, admin, operator,
  auditor), re-resolved in a read-only transaction, as the declarations read does. No mutation
  proof: these are reads of generated data.
- Transport: the declarations-read predicate (same-origin `Sec-Fetch-Site` and `cors` mode, CSRF
  header, no query, no body, no `Content-Type` or `Idempotency-Key`). Responses are `no-store`.
- `{schema}` is sent unescaped (parentheses included; `encodeURIComponent` leaves them alone) and must
  match `^[A-Za-z0-9][A-Za-z0-9._()-]{0,127}$`. An unknown family or a malformed schema is 400; an
  unknown pair is 404. An invalid embedded catalogue is 503; no partial catalogue is served.
- The builder adds **no save route**. Saving stays on the existing declaration save route
  (`POST /api/v1/mdm/declarations`) and profile routes, as BMC-0181.01 acceptance criterion 3
  requires, with their own fresh `operations.create` authority.

## 7. What pins the freeze

| Test | Fails when |
|---|---|
| `internal/mdm/schema` `TestBuilderContractShapeIsFrozen` (golden `testdata/builder_contract_v1.shape.golden.json`) | Any member of the Go contract is renamed, added, removed, retyped, or changes omission; the format string or family/class sets change. |
| `TestBuilderCatalogueRoundTripsGeneratedBytes` | Generator and runtime shapes diverge in either direction. |
| `TestBuilderDecodeRefusesContractDrift` | The runtime would accept an unknown member, another format or revision, an unknown class, unsorted or duplicate entries, or trailing data. |
| `TestBuilderSupportAgreesWithValidationTable` (golden `testdata/builder_validation_divergence_v1.golden.json`) | A descriptor's support differs from the row `ValidateKey` uses, other than the pinned shared-payload-type divergences (section 4); or a single-schema type diverges at all; or either side of a pinned divergence changes (the golden records both rows). |
| `TestBuilderEveryTypeHasAPickerGroup`; `tools/mdmschemagen` `TestBuilderGroupSourceMatchesCommittedCatalogue`, `TestBuilderCatalogueRefusesATypeWithoutAGroup` | A type has no group, a family or class is split across groups, or the source table drops a row the catalogue needs or keeps one the schema no longer has. |
| `TestBuilderCatalogueLoadsEveryGeneratedType` | A generated declaration or profile payload type is missing from the catalogue. |
| `TestBuilderCoveragePerSchemaIsFrozen` (golden `testdata/builder_coverage_v1.golden.txt`) | The type count changes, or any schema file (variants included) is lost, renamed, reclassed or changes its key count. |
| `TestBuilderValueFactsAreFrozen` (golden `testdata/builder_value_facts_v1.golden.txt`) | Any key's wire key (case-sensitive; 36 are dotted wire keys that differ from the last path segment), value kind, required flag, array-element marker, default, minimum, maximum, enumerated values or named successor change. |
| `TestBuilderReadsReturnIndependentCopies` | A read returns memory shared with the cached catalogue. |
| `TestBuilderDependantFactsAreFrozen` (golden `testdata/builder_dependants_v1.golden.json`) | Any schema fact a dependant relies on changes: field count, iOS/macOS floors, supervised-only keys on iPhone, deprecated keys and their successors. A schema bump shows here as a visible diff. |
| `tools/mdmschemagen` `TestBuilderCatalogue*` | Schema-file keying, array-element marking, successor derivation or determinism regress. |
| `internal/httpapi` `TestMDMBuilderRouteShapeIsFrozen` | Route paths, statuses, or OpenAPI members drift from the Go contract. |
| `TestMDMBuilderReadsServeTheFrozenContract` | The routes serve anything but the generated catalogue, or the authority and transport boundary weakens. |
| `just gen-check` | The committed catalogue is not what the pinned schema generates. |

Not pinned beyond `gen-check`: the `title` and `help` prose of types and keys, except the type title of
the 31 dependant schemas, which `TestBuilderDependantFactsAreFrozen` records. Every other member is
pinned by a test above: type identity, class, key count and successor by the coverage golden; each
key's path, wire key, value facts and successor by the value-facts golden; support rows by the
validation-table comparison.

For a deliberate change, update this contract, regenerate
(`go generate ./internal/mdm/schema`), rerun the schema tests with
`go test ./internal/mdm/schema -run Builder -update-builder-golden`, and review the golden diff.
Bump `BuilderFormat` when the descriptor or route shape changes as described above.

[release-diff]: https://github.com/apple/device-management/compare/9e7fdbe23990b2551c4b29b39bc8b0de956805eb...4247d8083a5d86f9e10df303ba5f60d7e5f48f3c
[release-siri]: https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/siri.settings.yaml
