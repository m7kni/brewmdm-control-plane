---
kind: design
reader: contributor
design_status: built
---

# Catalogue availability reconciliation

This page records a design. For how it works today, see
[the catalogue API reference](api/reference/catalogue.md). To check the list in the console, see
[Check package availability](guide/homebrew-management/index.md#check-package-availability).

Status: design record. Availability storage in `internal/catalogue` and the baseline and disagreement read
routes under `/api/v1/catalogue/availability` have since been built. The running service's OpenAPI document
is the authority for the routes.

## Decision

BrewMDM keeps two attributed availability sources and applies them at different
decision points:

1. The **control-plane baseline** governs policy-authoring warnings for a
   platform and architecture, before an endpoint exists.
2. The **endpoint confirmation** governs availability-sensitive compliance for
   that authenticated endpoint's reported platform and architecture.

The endpoint does not overwrite the baseline and the baseline never substitutes
for an endpoint confirmation during endpoint compliance. A disagreement is a
durable, operator-visible result containing both observations. It is never
resolved by choosing one value and discarding the other.

This is availability evidence, not installation evidence. An installed package
is proved only by the accepted inventory observation and its current-package or
package-change projection. Membership in `catalogue_metadata` proves only that
the package was included in the policy-derived catalogue query.

## Existing seams and constraints

- The pinned protocol already strictly decodes catalogue availability as
  `(platform, architecture, status, bottleTag)` with platform `macos` or
  `linux`, architecture `arm64` or `x86_64`, and status `bottle`, `no-bottle`,
  or `hard-refused`.
- The authenticated inventory acceptance transaction already stores the whole
  endpoint `catalogueMetadata` array in `device_homebrew_inventory_heads` and
  retains the raw observation evidence. The availability values are not yet
  normalized into attributed rows or exposed by the endpoint-neutral catalogue
  API.
- Device facts and dependency edges are independent observation families.
  Device facts do not become availability authority. Dependency edges remain
  endpoint observations of declared and installed relationships; they are not
  upstream availability or dependency-closure authority.
- The browser catalogue is currently an honest empty endpoint-neutral
  projection. The design below gives it a baseline source without pretending a
  browser user is an endpoint.
- Migration numbers 145, 146, and 147 are unavailable for reuse. This design
  consumes no migration and assigns no migration number. A later change
  must allocate the schema work.

## Availability vocabulary

The following meanings are fixed across storage, API documentation, console
copy, authoring warnings, and compliance:

| Status | Meaning | Meaning it must not acquire |
| --- | --- | --- |
| `bottle` | A prebuilt binary was reported for the exact platform and architecture. | Installed, install attempted, or install succeeded. |
| `no-bottle` | No prebuilt binary was reported for the exact platform and architecture. A source build may still be possible. | Cannot install or hard refusal. |
| `hard-refused` | The package manager refused this package kind for the exact platform. The current protocol permits this only for a cask on Linux. | Merely missing a prebuilt binary. |
| `unknown` | No trusted current value exists for this source and cell. This is a control-plane projection state, not a new protocol value. | Unavailable or not installed. |

Required product and API wording:

- `no-bottle`: **No prebuilt binary is reported for this platform and
  architecture. This does not prove the package cannot be installed.** For a
  formula, supplementary copy may add that a source build could still be
  possible.
- `hard-refused`: **This cask is refused on Linux.**
- `unknown`: **Availability has not been confirmed.**

No product surface may render `no-bottle` as "cannot install", "unsupported",
or an equivalent claim. Formula requirements and feed membership are not
availability signals. A cask's endpoint-reported refusal is the hard signal.

## Future persisted model

The schema implementation uses separate immutable observations and current
projections. It does not add source-free availability columns to catalogue or
inventory tables.

| Concept | Required identity and contents | Authority |
| --- | --- | --- |
| Baseline snapshot | Snapshot ID, generator format, generated-at time, source-as-of time, payload digest, platform/architecture coverage, freshness state, and activation time. | Control-plane authoring warnings only. |
| Baseline row | Snapshot ID, package kind and canonical identity, platform, architecture, status, optional bottle tag, and source=`control-plane-baseline`. | One attributed baseline observation. |
| Endpoint row | Device ID, accepted inventory observation ID, package kind and canonical identity, platform, architecture, status, optional bottle tag, collected-at and accepted-at, and source=`endpoint-confirmation`. | That endpoint's availability-sensitive compliance only. |
| Disagreement event | Device ID, package/cell identity, endpoint observation ID, baseline snapshot ID, both statuses and bottle tags, detected-at, and terminal supersession reference. | Operator evidence; never a third availability source. |
| Current disagreement projection | The latest unsuperseded disagreement for a device/package/cell. | Read optimization over immutable events. |

Endpoint rows are inserted only as part of accepting a current inventory
projection. They retain the exact accepted inventory observation ID, so an
operator can move from the availability result to the source evidence. A newer
endpoint observation or newly activated baseline evaluates the same cell and
appends or supersedes disagreement evidence transactionally.

All rows in one endpoint catalogue observation must report the endpoint
collector's one actual platform/architecture cell. Mixed cells are invalid. If
a compatible authenticated platform fact exists, a mismatch is invalid rather
than silently rewritten. The current device-facts contract is macOS-only, so
this cross-observation check cannot prove a Linux endpoint until the Linux
endpoint contract exists.

Baseline activation is all-or-nothing. A failed or partial refresh leaves the
last complete snapshot selected with its original source and age. It cannot
turn omitted packages into `no-bottle` or `hard-refused`.

## Reconciliation service

One server-owned service enforces precedence. Callers cannot choose a source or
pass a precedence flag.

### Authoring query

Input is `(package kind, canonical identity, platform, architecture)`. The
service reads only the selected baseline snapshot and returns its attributed
value, age, and freshness. Endpoint rows are not accepted as an input and cannot
suppress or strengthen a warning.

- `bottle`: no availability warning.
- `no-bottle`: warning with the required no-prebuilt-binary wording.
- `hard-refused`: high-severity warning with the cask-refusal wording.
- `unknown`, stale-beyond-trust, or absent package/cell: warning that
  availability is unconfirmed; omission is not interpreted as refusal.

These warnings are evidence for the author. They add no policy authorization
and do not silently change the existing activation rules.

### Endpoint-compliance query

Input is an authenticated device identity, its current accepted inventory
observation, and a package identity. The service reads only the endpoint row for
that same device, observation, and reported cell. It returns the baseline value
alongside it for explanation, never as fallback authority.

- If the package is currently installed in the same accepted inventory
  projection, ordinary installed-state compliance applies.
- If it is absent and endpoint status is `bottle`, ordinary desired-versus-
  observed compliance applies.
- If it is absent and endpoint status is `no-bottle`, absence alone is not
  marked non-compliant. The result is `not-evaluated` with reason
  `no-prebuilt-binary`; it does not claim installation is impossible.
- If it is absent and endpoint status is `hard-refused`, absence alone is not
  marked non-compliant. The result is `not-applicable` with reason
  `package-manager-refused`.
- If endpoint confirmation is missing or invalid, the result is `unknown`. The
  baseline must not turn it into either compliance or non-compliance. This
  design adds no second endpoint-freshness threshold: the accepted current
  inventory head and its visible collection/acceptance times retain their
  existing lifecycle.

Any installed-state assertion keys on the accepted observation ID and the
corresponding `device_homebrew_inventory_current_packages` or
`device_homebrew_inventory_package_changes` evidence. Tests must never infer
installation from `catalogue_metadata` membership.

### Disagreement

A disagreement exists when the current endpoint and selected baseline have
different statuses or different non-null bottle tags for the same package and
cell. A bottle in the embedded registry is the exception: an endpoint that
reports no bottle does not dispute it (see
[startup publication](embedded-availability-index.md#startup-publication)).
The service returns:

- `effectiveSource=endpoint-confirmation` for endpoint compliance;
- `effectiveSource=control-plane-baseline` for authoring warnings;
- both complete attributed values and their observation identities; and
- `disagreement=true` plus the durable disagreement-event identity.

Examples are intentionally asymmetric. Baseline `bottle` plus endpoint
`no-bottle` yields endpoint `not-evaluated` compliance while authoring keeps no
warning. Baseline `no-bottle` plus endpoint `bottle` permits normal endpoint
compliance while authoring keeps its baseline warning. Neither case rewrites a
source.

## API and console contract

The future closed API shapes expose source attribution rather than a flattened
boolean:

- catalogue authoring results carry `baselineAvailability`, baseline snapshot
  identity, generated/source times, freshness, and warning copy;
- device catalogue/compliance results carry `endpointAvailability`, inventory
  observation ID, collected/accepted times, the comparison baseline, effective
  source, compliance disposition, and disagreement identity;
- an operator-readable availability status surface lists baseline coverage,
  age, freshness, source digest, and current disagreement count; and
- device detail and package detail show the two sources in separate labelled
  rows. Disagreement is a visible state, not a tooltip or log-only condition.

The existing browser and device-session authorization boundaries remain. The
design does not expose raw retained inventory payloads, add a public endpoint,
or grant a browser user endpoint authority. OpenAPI descriptions must repeat
the `no-bottle` distinction and identify `hard-refused` as the only hard
availability signal in this contract.

## Proof plan and deliberate exclusion

Implementation acceptance requires focused proof that:

1. both row families retain source and observation/snapshot identity;
2. callers cannot select or invert precedence;
3. disagreement survives readback and is visible through authenticated API and
   reachable console surfaces;
4. the baseline cannot satisfy endpoint compliance when confirmation is absent;
5. `no-bottle` and `hard-refused` produce the frozen dispositions and copy;
6. installed-state cases assert the accepted observation and package-change or
   current-package row, never catalogue membership; and
7. partial baseline refresh and out-of-order endpoint observations do not erase
   the last complete attributed state.

The real end-to-end compliance result on Linux is outside this design. There is no enrolled Linux endpoint, so no local test, fixture, protocol
decode, or Linux container can prove the real end-to-end compliance result. It
remains open until a real Linux endpoint is enrolled and its authenticated
observation, package-change evidence, API result, and rendered operator state
are captured together.
