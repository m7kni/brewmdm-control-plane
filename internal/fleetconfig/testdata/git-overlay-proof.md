# Git overlay comparison - frozen proof contract

Review fixture for #3660 (Git sync), child 1. This is not a request or file format announcement. The table uses prevalidated symbolic records for the two MDM kinds; it does not admit arbitrary `spec` values.

## Source fixture

Use one fake repository and a moving `main`. The first resolution returns the full lower-case SHA `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`. A second resolution would return `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`. The fake only serves the nine paths below at the first SHA; `main` and the second SHA never serve the correct fixture. Exercise the resolver through its read transport, with no network, storage or credentials. Require one ref resolution and one read of each named path at that same full SHA, with no other reads or writes. The result reports that SHA. A single missing or unreadable file fails the comparison, even in the other environment. Only a present `[]` denotes an empty file.

| Path | Records, in fixture order |
| --- | --- |
| `base/groups.json` | `[z, g0]` |
| `base/ade-definitions.json` | `[a]` |
| `base/profile-assignments.json` | `[]` |
| `environments/preprod/groups.json` | `[g1]` |
| `environments/preprod/ade-definitions.json` | `[]` |
| `environments/preprod/profile-assignments.json` | `[p]` |
| `environments/prod/groups.json` | `[]` |
| `environments/prod/ade-definitions.json` | `[b]` |
| `environments/prod/profile-assignments.json` | `[]` |

All records are present. `g0` and `g1` are `DynamicGroup` resources with key `engineers`, name `Engineers` and a valid architecture rule: `g0` matches `arm64` and has description `Base only`; `g1` matches `x86_64` and has no description. `z` is a `DynamicGroup` with key `zz-shared`, name `Shared`, no description and the predicate `architecture equals arm64`. `a` and `b` stand for different typed `ADEDefinition` resources with keys `ade-common` and `ade-prod`. `p` stands for a typed `ProfileAssignment` with key `profile-pilot`, referring to an ordinary static group and an existing numbered library revision. Those references are target-local prerequisites, not a request to add either resource to this tree.

## Exact comparison oracle

| Key, in result order | Kind | Preprod source record and path | Prod source record and path |
| --- | --- | --- | --- |
| `ade-common` | `ADEDefinition` | `a` from `base/ade-definitions.json` | `a` from `base/ade-definitions.json` |
| `ade-prod` | `ADEDefinition` | unmanaged, no path or digest | `b` from `environments/prod/ade-definitions.json` |
| `engineers` | `DynamicGroup` | `g1` from `environments/preprod/groups.json` | `g0` from `base/groups.json` |
| `profile-pilot` | `ProfileAssignment` | `p` from `environments/preprod/profile-assignments.json` | unmanaged, no path or digest |
| `zz-shared` | `DynamicGroup` | `z` from `base/groups.json` | `z` from `base/groups.json` |

The `engineers` preprod canonical resource has only `g1`'s predicate and no base description; its digest is the digest of `g1`, not of merged fields or the whole file. Inherited records preserve their base path. Reversing the base array and reordering JSON object members preserve row order, per-side digests and paths. Nine empty arrays produce zero rows. Unmanaged is neither explicit `absent` nor a proposed deletion, withdrawal or release of ownership. A resource missing from both sides has no row. No comparison contains local actions, raw profiles, secrets or an apply plan.

## Refusal controls

Change one input at a time. Each refusal returns no comparison rows or partial result.

| Change | Expected result |
| --- | --- |
| Short or non-hex commit response | Refuse before reading any file. |
| Remove the prod assignment file, or return a redirect for it | Refuse; do not follow the redirect or use `[]` as a fallback. |
| Replace an array with `null`, append a second JSON value, or add a duplicate JSON member | Refuse malformed or non-closed input. |
| Add an unknown field, a backup kind, or a resource of the wrong kind for its file | Refuse. Validate each source record even if both overlays would replace it. |
| Repeat a stable key in one layer, or use an imported or instance UUID key | Refuse. |
| Rename `b` to `profile-pilot` | Refuse the cross-kind key collision even though the two records never appear in the same effective environment. Refuse the same collision across base and either overlay. |
| Explicit `absent` on either new MDM kind | Refuse; only omission is specified here. Existing three-file group deletion semantics are unchanged. |
| Exceed an existing fleet read or resource bound | Refuse; do not truncate a file or result. |

## Admission held for review

The resolver may compare only typed canonical records. Do not borrow the backup `ADEProfile` or `MDMProfile` shape, or add a permissive raw-spec fallback. Freeze the closed ADE definition fields against the native validation path, with provider binding and enrolment URL supplied locally. For a group library assignment, the native writer requires a static group with configured priority and an immutable numbered library row. A `DynamicGroup` in these files cannot satisfy that prerequisite.

Before planning a profile assignment, resolve the exact library payload identifier and revision on that target, and compare the SHA-256 of that row's original profile bytes. A missing row, missing digest, ambiguous row or digest mismatch refuses and names the assignment key. Neither a newer revision nor a different row with matching bytes can substitute. The synthetic profile-reference fixture supplies the effective `profile-pilot` row independently to each target, using different local IDs. It covers matching and changed bytes and the prod omission shown above. It does not exercise the nine-file transport, the static-group prerequisite or a live plan.

Keep the existing three-file Git request and paired-export request unchanged. The three-file request tests pinned group reads and existing group intent; the export request compares supplied revisions, not checked-out Git provenance. Neither is an implementation of this fixture.
