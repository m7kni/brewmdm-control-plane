# macOS security benchmark baselines

The contract for #370 (security benchmark baselines). A benchmark is a reviewed map from upstream
rule IDs to BrewMDM settings and checks. It is not a profile, a script runner, or a certification
of the device. It authorises no new fact collection, privileges or live operations. The first slice
and the shipped releases are at the end.

## Source and licence

This design uses one source: the NIST macOS Security Compliance Project (mSCP), for attributed rule metadata
and check IDs only. Pin [mSCP 2.0, Release 27.1](https://github.com/usnistgov/macos_security/releases/tag/release_27.1)
(`release_27.1`) to commit `ed2c210123db4fa9a195c0e4b065c7832051d328`. The tag is a label, not a
lookup at import time. The later fixture takes a subset of the pinned
[macOS 27.0 SP 800-53 Rev. 5 Moderate profile](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/baselines/macos/800-53r5_moderate_macos_27.0.yaml)
(Git blob `f2cced65b14f103ed7aedc775e10b15a00e89a96`). This selects a fixture source, not an
operator default or an approved full profile. The shipped catalogue uses the same commit for
[NIST SP 800-171](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/baselines/macos/800-171_macos_27.0.yaml)
and [DISA STIG](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/baselines/macos/disa_stig_macos_27.0.yaml).
No other baselines are included, and CIS material stays excluded.

The [licence at that commit](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/LICENSE.md)
(blob `5170c64674bb1e143138e99b8f9af2c97ebb7526`) grants
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) except as noted. It expressly excludes
Apple's vendor descriptions. BrewMDM also excludes CIS material, including CIS references and
benchmark membership, and nothing grants use of any other excluded or uncleared material. Apply
the licence to reviewed allowed fields only, not to the archive as a whole. For each new pin or
file, verify the licence and any local notices before retaining facts. Withhold the release if
field provenance or permission cannot be verified.

Attribute the macOS Security Compliance Project and its contributors, as identified by the
[pinned project credits](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/README.md).
Keep the commit-specific source links and the licence and notice links with any distributed
projection. Preserve applicable upstream credits, notices, disclaimer and indications of prior
changes by reference. Mark this adaptation as a selection of identifiers with BrewMDM-authored
mappings. Do not imply NIST endorsement.

## Allowed source facts and release identity

There is a closed input projection. These are the only facts that may come from upstream data:

| Source location | Allowed fact |
| --- | --- |
| Selected baseline file | Exact `platform.os` (`macOS`), `platform.version` as a version string, and the literal rule IDs in `profile[].rules[]`. The baseline ID is the exact pinned file stem. Do not retain section labels or ordering. |
| Selected rule file | Exact top-level `id`, which must match the reviewed path and profile membership. If review confirms `platforms.macOS.enforcement_info.check` is present, `checkId` is that same `id` as a locator. Otherwise it is absent. The check body is neither retained nor used to derive an ID. |
| Source record | Fixed project name, repository, release tag, commit, baseline and rule paths and Git blob IDs, plus the pinned licence and attribution links. Derive source URLs from those pinned locations, not from links in rule files. |

No upstream titles, descriptions, discussions, rationale, tags, references, expected values,
organisation-defined values, check or fix bodies, payload keys or values from `mobileconfig_info`
or `ddm_info`, example profiles, generated guides, or arbitrary text. Do not translate excluded
content, retain raw source in the repository or a fixture, or echo it in errors. The fixed source
credits and licence are attribution, not part of the benchmark rule data. BrewMDM's local review
owns the interpretation, typed values, eligibility, output check binding, and reason codes.

A release needs an exact set of in-scope IDs, each bound to its source path and blob ID and a
BrewMDM-owned mapping. A fixture subset must itself be explicitly named and declared a subset.
Compare the original selected profile and rule blobs to the reviewed pin before projection. A
new, missing, moved, changed, duplicate or unowned in-scope rule refuses the entire candidate,
even if its ID or the allowed facts are unchanged. Refuse unknown fields or trailing bytes at the
projected-record boundary. The upstream files can contain excluded fields; project from an
explicit allowlist, not by removing known bad keys from a generic copy. No partial success,
implicit addition, downgrade to `unsupported`, or fallback to another source or release.

The immutable benchmark revision is `sha256:` plus the lowercase SHA-256 of canonical projected
bytes. Include the format `brewmdm.macos-security-benchmark.v1`, source and licence pin, declared
scope, and all owned mappings,
dispositions, reasons, and exact consumer bindings (including relevant schema and posture policy
revisions). Sort rules by exact source ID and setting keys by canonical path. Use a fixed field
order, explicit typed scalars and compact UTF-8 JSON without a trailing newline. Exclude clock,
input order, paths on the reviewer machine and device evidence. A second review and a new revision
are required for any source, scope, mapping, reason or consumer binding change. The prior revision
never changes in place. The [portable baseline manifest](../../internal/mdm/baseline/manifest.go)
is a precedent for immutable digest checking; its laptop/server rows and bindings are not
benchmark import targets.

## Classification and typed configuration

Classification is per rule in the published revision, not per observed device. Once the source
and mapping pass review, apply these cases in order. A mapping that claims a setting or check that
is invalid or has drifted is a refusal, not a capability downgrade.

| Disposition | Admission | Output |
| --- | --- | --- |
| `enforceable` | An existing validated typed setting covers the requirement and an exact existing posture rule observes its effect. | Typed configuration intent and the posture binding. Reason `validated-setting-and-evidence`. |
| `check-only` | The exact posture rule exists but the reviewed mapping allows no equivalent setting through existing authority. | Posture binding only. Reason `no-supported-setting`. |
| `unsupported` | Neither a complete enforceable mapping nor an exact posture check is available. | Neither projection. Record `no-equivalent-evidence` with the missing fact or predicate noted in BrewMDM's reviewed rationale. A setting by itself is not a complete enforceable mapping. |

A configuration intent names a generated family, canonical schema selector, wire payload or
declaration type, key paths, closed typed values, and a supported macOS target (including OS,
channel, scope, enrolment and supervision). Validate the root and each key with
[`schema.ValidateKey`](../../internal/mdm/schema/schema.go) and the current product validator,
such as [`profiles.Validator.Validate`](../../internal/mdm/profiles/validator.go). Pin the
relevant [`AppleDeviceManagementRevision`](../../internal/mdm/schema/types_generated.go); a
catalogue entry alone is not a grant. Use the existing configuration save, target validation,
assignment and authority decisions if delivery is ever separately approved. A target refusal
cannot be resolved by a different channel, a raw payload, managed-preference escape hatch or a
command. Refuse contradictory values for the same setting on overlapping targets instead of
choosing a winning rule. A proposed or acknowledged configuration is not posture evidence.

## Posture and deviations

For this design, a posture binding is an exact tuple of existing `policyId`, `policyVersion`
and `ruleId` for the same requirement, predicate and applicability. Use the current
[`posture.MacOSPolicy` and `MacOSObservations`](../../internal/posture/macos.go), not upstream check
output. Preserve the [`posture.Verdict` and `RuleResult`](../../internal/posture/evaluate.go)
state and reason, evidence source, observed time, age and typed observed value, and effective
exception reference. Use the verdict for the same enrolment, joined by the exact policy and rule
identity, not by a display label, ID slug or similar fact. Absent or mismatched verdicts are
unavailable evidence, never compliance. An unsupported rule stays visible as a coverage gap and
gets no synthetic verdict or exception. Do not compute a second aggregate or claim whole-benchmark
compliance from the mapped checks.

Use the existing [`posture.Service`](../../internal/posture/service.go) read, device and cohort
exception paths. A deviation is the underlying verdict (for example `non-compliant` with
`value-mismatch`), not a new state. `excepted` remains a time-bounded waiver, not a pass, and
retains the evidence. Existing Owner grants name the current enrolment or a static cohort pinned
to its still-current revision. Grants, expiry, revocation, switches, conflicts and enrolment
applicability keep the existing precedence; unknown, stale, not applicable and evaluation errors
are not recast as success. An import neither creates exceptions nor changes a target; reuse an
existing exception only by displaying the exact rule result that already honours it. A changed
meaning must never borrow a previous rule's exception by keeping the same spelling. The existing
stores key exceptions by policy and rule, not by policy version; a version bump alone is not an
exception fence. Anything requiring a new check identity or a changed policy is outside this slice.

Bounds stay with the owning consumers. [`PostureLimitsV1`](../../api/posture_limits.go) reads the
[posture limits](../../api/posture-limits.v1.json) for fact age, offline age, exception duration,
fleet and exception history sizes and operation timeout. The existing
[posture routes](../../internal/httpapi/owner_posture_routes.go) retain their identifier grammar
and the [admin API response limit](../../api/admin-api-limits.v1.json); an upstream ID is not a
route or storage key. These are not import limits. Any later importer must have its own reviewed
limits file for source bytes, nesting, rule count and identifier length, and refuse over-bound
input before partial output. Do not add or change a bound in this slice.

## Later fixture and review

Use a small offline fixture with only the permitted fields and a hand-reviewed golden. The
pinned profile includes these candidate anchors, not a bundled corpus or a shipped mapping:

| Upstream rule and check ID | Expected reviewed output |
| --- | --- |
| [`system_settings_firewall_enable`](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/rules/system_settings/system_settings_firewall_enable.yaml) | `enforceable`: typed profile `com.apple.security.firewall` / `EnableFirewall` boolean `true`, checked by `macos` / `firewall` from `firewall-enabled`. The observed firewall state is evidence of the control, not a claim that the upstream check ran. |
| [`os_sip_enable`](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/rules/os/os_sip_enable.yaml) | `check-only`: `macos` / `system-integrity-protection` from `system-integrity-protection-enabled`. No approved setting in this mapping and no remediation. |
| [`system_settings_gatekeeper_identified_developers_allowed`](https://github.com/usnistgov/macos_security/blob/ed2c210123db4fa9a195c0e4b065c7832051d328/src/mscp/data/rules/system_settings/system_settings_gatekeeper_identified_developers_allowed.yaml) | `unsupported`, `no-equivalent-evidence`: BrewMDM does not collect the allowed app-source tier as posture evidence. A generic enabled flag or a typed setting does not prove it. No configuration, posture binding or waiver. |

Exercise the future projection boundary with the same declared inputs twice and with reordered
projected records; assert canonical bytes and the independently reviewed revision, not just equal
counts. Pin the exact unsupported reason and absence of both outputs. Change one allowed field,
one unprojected source blob ID, one mapping, and the membership in separate negative cases; each
must refuse against the old pin. A separately reviewed next revision must have different canonical
bytes and identity while the old golden stays unchanged. Add a synthetic excluded-text canary and
assert it cannot appear in output or refusal details. Validate the firewall intent with the real
profile validator; use fixture observations (including fresh mismatch, stale, absent and
conflicting evidence) and the real posture evaluator. Reuse the posture service's cohort fixtures
for membership eligibility; eligibility is not decided by the pure evaluator. Check that a sole
matching active exception is rendered as `excepted` with evidence, and that expiry, a different
policy or rule, or an ineligible cohort leaves the mismatch visible. No device, credentials,
upstream execution or network dependency in the fixture.

Before a later implementation or repin is accepted, a source/licence review confirms the allowed
fields, exclusions, attribution and blob set. An independent security and MDM review checks every
mapping against the typed validator and actual evidence producer, exception identity, refusals
and fixture golden. Keep those decisions in the change review, not in imported data.
The original design covered AC1 only. At that point, the versioned import and the end-to-end
deviation/exception proof (AC2 and AC3) remained open. See [Shipped release](#shipped-release).

## First slice

The projected-record boundary, the import and the per-enrolment report live in
`internal/mdm/benchmark` ([import](../../internal/mdm/benchmark/import.go), [report](../../internal/mdm/benchmark/deviation.go)). The package pins the source above and
reads only a projected candidate, never an upstream file. A BrewMDM review (scope, mappings,
dispositions, reasons and the reviewed identity) turns that candidate into a revision. The report
joins a revision to one enrolment's verdict as the [posture service](../../internal/posture/service.go)
reads it, so device and cohort exceptions keep their existing rules. The three anchors above are
test fixtures with hand-written goldens, not a shipped mapping.

## Shipped release

[`Project`](../../internal/mdm/benchmark/upstream.go) reads a local checkout of the pinned commit
(`go run ./tools/benchmarkproject`) under the bounds in
[benchmark-source-limits.v1.json](../../api/benchmark-source-limits.v1.json). It verifies the baseline,
licence and credits blobs, takes only the allowed facts by name, and refuses the whole source
otherwise. The server never reads upstream files and needs no network: it embeds the projected
candidate and BrewMDM's review under `internal/mdm/benchmark/published` and imports them at start. Pass the pinned file stem with
`-baseline` to project a particular profile for review.

The published records cover each pinned macOS 27 profile in full (scope kind `profile`, named by
the baseline). They keep rules whose applicability BrewMDM cannot determine as coverage gaps.
For instance, the installed macOS version is not evidence that the vendor still supports it,
and a device fact does not establish the last signed-in user's hot corner settings. The
FileVault rule requires both that FileVault is on and that a user cannot turn it off. Only the
first is collected, so the rule remains unsupported: half of a requirement is not a check of it.

A change to the Apple schema revision or the macOS posture policy version refuses the release until
a review pins a new identity, as the rules above require. A refused release is refused alone, with
one fixed code. The server still starts, the catalogue and the console name the refusal, and the
release is not imported or rendered. Imported revisions stay readable: their mapped rules are
unavailable (`policy-mismatch`) when the posture policy has moved. A test, not the server, requires
every shipped release to hold.

A revision is reviewed for its baseline's major macOS version and every release of it. A configuration
intent for another version refuses the import and the rendering, and the rendered profile names the
version. In a report a Mac on another version is `not-applicable` for every mapped rule and one that
has reported no readable version is unavailable, whatever its posture says. Delivery stays with the
group assignment: the administrator chooses a group of Macs on the reviewed version.

An Owner imports a shipped revision. The import is the next append-only version of its baseline: it
stores the canonical bytes under their identity and, in one transaction, creates the bound posture
checks as a new compliance check policy assigned to no group. Importing changes what no device is
held to, grants no exception and sends nothing. The enforceable intents render as one configuration
profile that an administrator assigns through the existing group assignment, under its own authority
and target validation. The import keeps the check policy revision it created beside the current one.
Per-Mac and per-rule fleet views join a revision to the posture service's
verdicts, so deviations and exceptions are the existing ones. There is no total across rules.

Stored bytes are read by the reader of the format they declare
([stored](../../internal/mdm/benchmark/stored.go)). A format's reader, types and golden are frozen, so
a later format leaves every earlier import readable.
