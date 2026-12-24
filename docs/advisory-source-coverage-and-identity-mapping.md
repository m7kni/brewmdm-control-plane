---
kind: design
reader: contributor
design_status: approved
---

# Advisory source coverage and identity mapping

This page records a design. For how it works today, see
[Advisory provider matching](advisory-provider-matching.md).

Status: design record. No runtime behaviour changes in this document.

## Decision

BrewMDM should keep OSV.dev as its first advisory provider, but it must stop
treating the five compiled formula mappings as the long-term catalogue. Build a
versioned, reviewable catalogue from reproducible Homebrew and OSV metadata.
Candidate generation and mapping activation are separate steps: generated rows
are inert, and the runtime maps only rows a reviewer approved.

There is no native Homebrew advisory dataset in the current OSV export. Scaling
coverage therefore means mapping an exact Homebrew formula identity to a
reviewed upstream package or repository identity. A formula token on its own is
never sufficient evidence.

## Measured provider coverage

Measurements were taken directly from the public APIs and data exports on 24
August 2026 between 22:59 and 23:04 UTC.

### Native ecosystem check

- `https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt` returned
  46 exported ecosystems. None was Homebrew.
- `HEAD https://osv-vulnerabilities.storage.googleapis.com/Homebrew/all.zip`
  returned HTTP 404.
- `POST https://api.osv.dev/v1/query` with package ecosystem `Homebrew`, name
  `curl`, and version `8.10.1` returned HTTP 200 with `{}`. This is not evidence
  of native coverage: the export has no corresponding ecosystem or dataset.
  It also shows why an empty query response cannot by itself distinguish an
  unsupported coordinate from a supported package with zero findings.
- The OSV API accepts the provider's current `OSS-Fuzz` coordinates. A batch
  query for the five curated mappings at the Homebrew formula API's then-current
  stable versions returned HTTP 200 with five results: four empty and one with
  three advisory IDs. This proves the query route works, not that the five rows
  provide representative formula coverage.

The official contracts used for this measurement are the
[OSV API](https://google.github.io/osv.dev/api/),
[OSV data exports](https://google.github.io/osv.dev/data/), and the
[Homebrew formula API](https://formulae.brew.sh/docs/api/).

### Mapping opportunity

The Homebrew formula API returned 8,571 formulae. Repository evidence from
`homepage`, `urls.stable.url`, and `urls.head.url` produced:

| Formula metadata result | Count |
|---|---:|
| Exactly one normalized GitHub repository candidate | 6,120 |
| Conflicting GitHub repository candidates | 33 |
| No GitHub repository candidate | 2,418 |

An exact normalized-repository join against the current OSV `OSS-Fuzz` export
is a deliberately conservative lower bound. It found 193 formulae with at least
one GitHub repository match: 189 mapped to one OSV project candidate and four
mapped to multiple project candidates. These are review candidates, not 193
approved mappings. The count excludes valid upstreams hosted elsewhere and
therefore sizes a first batch rather than total possible coverage.

### Repository-query seam

OSV can also be queried with a reviewed `GIT` repository coordinate. A direct
query for the upstream curl repository at version `8.10.1` returned 66 records,
forming 33 alias-equivalent pairs. The returned documents can omit
`affected.package` and express the affected set through repository ranges.
The current provider requires an exact `affected.package` ecosystem and name,
so substituting repository URLs into the existing package coordinate would
turn valid results into `provider-unavailable` or duplicate findings. Repository
coordinates need an explicit provider contract and are not part of the first
catalogue expansion.

## Existing contract to preserve

The current implementation already gets four important boundaries right:

- `HomebrewPackage` contains package-level data only.
- `MappedPackage` excludes device and observation identifiers.
- unmapped, zero-findings, provider-unavailable, disabled, and findings are
  distinct persisted states;
- mapping provenance and catalogue version are stored with each assessment.

The expansion changes the source and breadth of curated mappings. It must not
weaken those boundaries or make provider I/O part of inventory acceptance.

## Catalogue model

The catalogue is a reviewed, versioned artifact with this logical shape:

```text
catalogue
  version
  generatedAt
  homebrewSnapshot { fetchedAt, tapGitHead, sha256 }
  osvSnapshot      { fetchedAt, generation, sha256 }
  rows[]
    formula        { kind, tap, token }
    coordinate     { type, ecosystem?, name?, repository? }
    disposition    approved | rejected | ambiguous | pending
    evidence[]     { sourceField, rawURL, normalizedRepository, upstreamRecord }
    reviewer
    reviewedAt
    rationale
```

`type` is closed initially to `package`. A later `repository` type lands only
with the matching provider changes. Runtime validation rejects unknown coordinate
types, duplicate formula identities, multiple approved coordinates for one
formula, incomplete review metadata, and source digests that do not match the
generated artifact.

The exact Homebrew key remains `{kind, tap, token}`. Aliases, old names, and
versioned formulae are evidence for the review queue, not implicit inheritance.
An approved mapping for one token does not automatically authorize its aliases
or a sibling such as a versioned formula.

An approval names the upstream package for every version of that formula. The
version recorded in its evidence is not a limit. The advisory's own ranges
decide whether an installed version is affected, using the upstream version
without Homebrew's `_N` revision. An installed version that cannot be compared,
such as a `HEAD` build, has no conclusive result and is never reported as clean.
An open finding stays open until a later conclusive result resolves it. An
advisory from a partial provider answer is listed, and its package is marked
incomplete.

## Finding counts over time

A finding counts once per device and advisory for each package identity
(kind, tap and token). An MDM app uses its enrolment and bundle identity.
Several installed versions affected by the same advisory do not add to the
count. These are counts within reviewed mapping coverage, not a claim about
unmapped software.

An open finding total counts current reports from a complete observation of
active agent endpoints and active Mac MDM device enrolments. When inventory or
an assessment within that coverage is incomplete, the open total is unknown.
The refresh page shows the number actually reported beside that unknown total.
A missing app list can leave an earlier episode open without reporting it
again. An inconclusive answer does not close an episode or prove a fix.

A current app list showing the app absent is evidence of uninstall. A Mac can
explicitly report an empty array; BrewMDM retains a fact from that response.
An acknowledgement without a list, or a list whose facts no longer survive,
is not evidence that the Mac has no apps. An agent's current inventory head
likewise distinguishes a reported empty package inventory from no report.
A conclusive clean answer for an installed app can also close a finding.

The vulnerability trend stores separate agent and Mac aggregate samples when
inserting each refresh. Each sample records eligible subjects, subjects with
inventory, fully assessed subjects, reported findings and completeness. The
ordinary and scoped reads combine the two sources without exposing device
identities. Later checkout, revocation and removal of assessment, finding or
transition rows do not recalculate these samples. Inventory retention can
remove a refresh itself, and device erasure can remove its underlying detail.
The value-only aggregate on a retained sampled refresh does not recover that
detail. Older refreshes can show only what survives in finding rows; without
the original evidence, their total remains unknown.

The daily dashboard applies the same eligibility and counting rules at
capture time, using only the latest completed refresh of that UTC day. A
checkout before capture removes that enrolment from the daily population only.
Current inventory must match the refresh's assessment coordinates. An
unchanged inventory report does not change those coordinates; changed inventory
needs an assessment of the new projection. Findings from earlier refreshes are
not carried into the day's reported count.

The dashboard records the first daily observation even when the total is
unknown. A complete answer shows the total, including a genuine zero. A
partial answer shows an unknown total alongside the number actually reported,
which can also be zero. If the refresh was unavailable or no eligible subject
had usable inventory for it, a missing answer shows an unknown total without a
reported count. An unrecorded day is different: with no same-day refresh at
capture there is no point yet, so a later tick can record one. Once recorded,
the point is not recalculated for subsequent refreshes, checkouts or pruned
evidence. Retention can remove the whole point. Existing count-only daily
points are kept as recorded; coverage cannot be inferred after the fact.

## Candidate generation

Candidate generation is an offline build or maintenance command, never a
runtime path:

1. Fetch the Homebrew formula snapshot and OSV exported ecosystem snapshots.
   Record their timestamps or revisions, transport metadata, and SHA-256
   digests before parsing.
2. Normalize repository URLs conservatively: scheme and a terminal `.git` may
   differ, but repository owner and name must remain exact. Redirects, mirrors,
   forks, and organization renames are retained as separate evidence until a
   reviewer resolves them.
3. Build an upstream index from OSV package coordinates and repository ranges.
4. Emit candidate rows with every supporting and conflicting field. Token
   equality, a description, or a display name never creates a candidate.
5. Compare a new snapshot with the last reviewed one. A changed upstream
   repository, disappeared OSV project, or newly conflicting candidate marks
   the row stale and makes it unmapped until reviewed again.
6. Produce coverage counts for pending, approved, rejected, ambiguous, stale,
   and no-candidate rows against the same snapshots.

The generator may prioritize formula identities observed in the local fleet,
but it must not put fleet or device identifiers in the candidate artifact and
must not transmit them to Homebrew or OSV. A full public core-formula snapshot
is the reproducible input; private and custom tap tokens remain local and
unmapped.

## Review and false-positive handling

Review is fail-closed:

- A unique exact repository match is a fast review lane, not automatic
  approval.
- Multiple Homebrew repository candidates, multiple OSV project candidates,
  forks, vendored source, or a repository shared by several independently
  versioned products is `ambiguous`.
- A homepage is supporting evidence only. It is not sufficient where the
  source URL points elsewhere.
- An approved ecosystem-and-name coordinate must be checked with representative
  formula versions. Ecosystem-specific version syntax, prefixes, revisions, and
  epochs must be recorded; a successful HTTP response does not prove the
  queried version was interpreted as intended.
- A rejected candidate records why, so the same attractive false match is not
  proposed on every refresh.
- A catalogue refresh never silently keeps an approval whose source evidence
  changed. The row becomes stale and the runtime reports it as unmapped.

The console should show catalogue version and coverage counts from the backend.
It must not keep a hardcoded list of mapped tokens. "Unmapped" continues to
mean no reviewed upstream identity, not zero known vulnerabilities.

## Repository-backed queries

Repository queries can expand beyond ecosystems that expose package
coordinates, but they require a separate security-sensitive implementation:

- represent repository coordinates distinctly rather than overloading
  `Ecosystem` and `Name`;
- preserve the query-to-result association when `affected.package` is absent;
- canonicalize alias-equivalent advisory records before persistence;
- accept an affected result only when OSV's response proves the supplied
  version is in range;
- never manufacture a commit from a Homebrew version or guess a fixed version
  from a Git range.

Until that contract lands, the first expanded catalogue should approve only
package coordinates that the current provider can validate.

## Delivery sequence

| Step | Outcome |
|---|---|
| 1. Candidate generator | Deterministic Homebrew/OSV candidate generator and inert evidence snapshot |
| 2. Reviewed catalogue | Validated reviewed catalogue loader, persisted provenance, and dynamic coverage presentation |
| 3. Repository coordinates | Repository-coordinate provider support, alias canonicalization, and conservative range handling |
| 4. First batch | Review and publish the first exact-repository candidate batch without a forced approval target |

Step 1 should land first. Steps 2 and 3 then consume its frozen artifact
contract independently. Step 4 depends on steps 1 and 2; it may publish an
OSS-Fuzz-backed expansion without waiting for repository queries. Cask coverage
is separate work.

## Recommendation

Proceed with the candidate generator and reviewed catalogue before adding more
handwritten map entries. The measured exact-repository join is already large
enough to justify tooling, while the 33 conflicting Homebrew candidates, four
ambiguous OSV matches, and repository-query alias pairs show why automatic
activation would create a false-positive boundary. Keep the provider seam,
explicit unmapped state, and no-device-data contract unchanged.
