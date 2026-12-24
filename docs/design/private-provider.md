# Private Terraform and OpenTofu provider

The private Terraform and OpenTofu provider source supports import by UUID, refresh and plan for existing static groups. The client reads the group from the configured instance. It refuses create, update and delete. Private release packaging and distribution remain pending.

The proposal in #3661 (infrastructure provider) extends this client with checked static group writes and an assignment resource that references one existing library profile revision. Device delivery stays with the control plane.

## Distribution and trust

The provider is distributed privately, not through a public registry. Before distribution, supply a private release archive per supported OS and architecture with checksums, a filesystem mirror layout, an explicit three-part provider address and a pinned version shared by both CLIs. Use the same address in the binary, mirror and required providers. Exclude it from direct discovery. No provider registry publication or public release.

Serve plugin protocol **6** with the Go Plugin Framework. Start the compatibility matrix with [Terraform 1.11.4 (6.8)](https://github.com/hashicorp/terraform/blob/v1.11.4/docs/plugin-protocol/tfplugin6.8.proto) and [OpenTofu 1.9.1 (6.5)](https://github.com/opentofu/opentofu/blob/v1.9.1/docs/plugin-protocol/tfplugin6.5.proto). These are source baselines, not minimum supported versions or a runtime result. Both expose resource read, import, plan, apply and data source read. Use that intersection, not newer optional fields. Negotiate the major, not a minor. Lock dependencies and CLI artefacts.

Configure `endpoint` as a required HTTPS origin, without user information, query or fragment. One state per origin. Inject `BREWMDM_AGENT_TOKEN` into the provider process from a secret reference at run time. No token argument, Terraform variable, file contents in HCL, credential data source or fallback session. Resolve again for saved-plan apply. Reject missing credentials before network access. Send only a bearer header to that origin, without browser headers or redirects. Never persist the credential in state, private plan data, diagnostics, logs or fixtures. Report operation, status and safe error code, not headers or raw bodies.

The current static group read requires `device-groups.read`. The proposed writes in #1602 (automation API) also use `device-groups.manage`, plus `operations.read`, `operations.create` and `fleet.read` for assignment and library access. The server checks the issuing authority and records attribution. See the [route inventory](../agent-credential-routes.csv) and [checked workflow](../agent-credentials.md#checked-reference-only-group-assignments).

## Proposed schema and identity

Both resource types have computed `id` (canonical UUID string) and `current_revision` (integer). Each has a data source of the same name taking only `id` and computing all other fields. Import takes the resource UUID alone in the configured instance. Run the same read as refresh. Never match by name, payload identifier, list position or another instance's key. An import changes state only, not server ownership.

| Resource | Required inputs | Other inputs | Changes |
| --- | --- | --- | --- |
| `brewmdm_device_group` | `name` (string), `endpoint_ids`, `enrolment_ids` (sets of UUID strings) | `description` (optional non-empty string, absent means null), `layer_priority` (optional integer, absent means unmanaged) | Revise in place. Both sets are authoritative. Use explicit empty sets for no members. A priority change is its own checked write. |
| `brewmdm_profile_assignment` | `group_id`, `library_profile_id` (UUID strings), `display_name` (string) | None | A new `library_profile_id` is a checked revision in place and keeps the assignment UUID. Replace on a new `group_id` or `display_name`, showing retraction before creation and the possible interruption. |

Do not manage membership separately or flatten a dynamic rule into a static snapshot. The assignment references a numbered, immutable library row, not the latest matching revision. It does not own the group or profile. A group must have a layer priority before assignment, and group creation alone does not meet this prerequisite. The group resource manages the priority only when `layer_priority` is configured. It also exposes computed `layer_priority_revision`, which is 0 while the group has none. Do not set a priority that the configuration does not name, and never restore one. The server has no route that removes a priority, so dropping the attribute stops managing it and leaves the server value in place.

## Proposed read, plan and apply workflow

All routes below are under `/api/v1`. Plan refreshes by GET only. Validate known inputs, defer unknown references and show the CLI's ordinary field diff. Never mutate to preview. Carry the observed revision from refresh to apply, including on destroy. Do not substitute a newer revision after approval. Use a fresh `Idempotency-Key` for each logical POST, reused only for an identical retry. After an ambiguous result, recover the receipt or read by known ID. Never repeat an uncertain create with a new key. Read back after writes. If a create returned an ID but refresh failed, preserve the ID for recovery.

### Static group

1. `GET /device-groups/{groupId}`. Require `result.group.id`, `kind: static`, and matching `result.revision.groupId` and `revision` at `group.currentRevision`. Read name and description, `revision.endpointIds` and `revision.mdmMembers[].enrolmentId`. Ignore display projections, ordering and timestamps. Reject unsupported ownership or incomplete authoritative membership rather than clearing it.
2. `POST /device-groups` with `name`, optional `description`, `endpointIds` and `enrolmentIds`. Read `result.group.id`. For a change, POST the complete desired fields plus `expectedRevision` to `/device-groups/{groupId}/revisions`.
3. `GET /mdm/device-groups/{groupId}/layer-priority` on every refresh. Require the same `groupId`. A null `priority` with `priorityRevision` 0 means the group has none, which is not an error. When `layer_priority` is configured and differs, `PUT` the same path with `priority` and `expectedPriorityRevision` from that read, using 0 for a group with none. A 409 with cause `stale-priority-revision` means someone else moved it: stop and re-plan.
4. For a planned destroy only, `DELETE /device-groups/{groupId}` with quoted decimal `If-Match`, no body, content type or idempotency key. A 204 confirms deletion. A retained assignment or a layer priority still blocks deletion, even after retraction. Keep state and explain the conflict, never cascade.

### Profile assignment

1. `GET /mdm/layer-assignments/{assignmentId}`. Check `assignmentId`, `authoringKind: profile`, `selectorKind: group`, `groupId` and `displayName`. Select exactly one `revisions[]` row by `revision == currentRevision`, not by order. Require `state: claim`, `profileId` and no absent keys. Validate the target group and `GET /mdm/builder/profiles/{profileId}/revisions`: the exact `profile.id` must match and `profile.reinstall` must be a boolean, including false. Null means unnumbered. Do not retain history, authors or profile contents.
2. `POST /mdm/layer-assignments` with `authoringKind: profile`, `selector: {kind: group, groupId: ...}`, `displayName` and only `claim: {libraryProfileId: ...}`. Save `assignmentId`. The receipt's `evaluation_pending` is not the current claim or evidence of installation.
3. Change the pinned revision by `POST /mdm/layer-assignments/{assignmentId}/revisions` with only `claim: {libraryProfileId: ...}` and `expectedRevision`. The assignment keeps its UUID and the pin is exact. Confirm that the new head is a claim on the requested `profileId`. A retracted assignment takes no new pin: plan a new assignment instead.
4. Destroy by the same route with only `state: retracted` and `expectedRevision`. Confirm the new head is retracted. Leave siblings and library rows intact.

Both checked revisions return 409 with cause `stale-assignment-revision` when the head has moved. Never fall back to a claim without `expectedRevision`: the server refuses it for a group library assignment. Replacement on a new group or display name is two operations, not atomic. A failed create after retraction needs a new plan.

### Drift and ownership

Show out-of-band changes on refresh. A confirmed absent managed object or retracted claim leaves state and plans creation if still configured. On import or data source read, absence is an error. A missing dependency, ambiguous 404, unsupported selector, access failure, malformed response or outage is not absence. Keep prior state and diagnose. On 409 stop and re-plan. Never repair on read or automatically retry against a new head.

Keep #3660 (Git sync) and provider management disjoint. The [fleet contract](../fleet-as-code-v2.md) treats omission as unmanaged. Its exports and comparisons do not grant ownership, and a profile backup is not an apply document. This provider neither creates a fleet plan nor calls fleet apply, suspends ownership or edits Git. Leave fleet-owned and suspended objects to their existing workflow. Use a separate state for each environment and one writer per object. Assignment detail has no Git ownership marker. Do not infer one from a group or claim to detect dual management. Keep assignment targets disjoint until fleet ownership is enforced by the server and exposed to this client. Then use that contract to refuse management of fleet-owned or suspended assignments, not to allow shared ownership.

Never delete by comparing a list with configuration. An object never imported or created is unmanaged. Unlike omission from a fleet bundle, removing a tracked HCL block requests a destroy in the CLI plan. Only applying that destroy invokes the checked delete or retraction. To stop managing without deletion, remove the state binding without destroy and remove the block before planning again.

## Two synthetic acceptance fixtures

- **Static membership.** Create `fixture-lab` with both sets empty and no `layer_priority`. Expect a refresh that reports priority revision 0. Configure a priority, apply, and expect revision 1. Change it externally between plan and apply and expect 409. Add seeded endpoint `00000000-0000-4000-8000-000000000001` and agentless enrolment `00000000-0000-4000-8000-000000000002`. Import the returned group ID into clean state and expect no diff. Change the description externally between plan and apply. Expect 409, no lost edit, then a fresh diff. Destroy the unused group with the reviewed revision. An unrelated group survives.
- **Pinned assignment.** Seed a separate empty local group with priority, two numbered revisions of one harmless library profile and a sibling assignment on another empty group. Target the older revision by UUID with display name `fixture-pin`. Import by returned assignment UUID. Expect no diff despite the newer revision. Reject an unnumbered copy. Change the pin and expect one in-place revision under the same assignment UUID. Race that change against a retraction planned from the same revision and expect one 409. Refresh, then retract the live fixture claim if present. Confirm the sibling and library rows are unchanged. A blocked group delete must not erase state.

## Build slices

1. **Small - private provider shell.** Install from the mirror on both pinned CLIs, configure by environment, and verify missing credentials and redacted failures. No registry fallback.
2. **Medium - static groups.** Extend read and import with a data source, the layer priority and checked lifecycle against #1602 (automation API). Run the first fixture on a disposable control plane.
3. **Medium - profile assignments.** Implement exact library lookup, import, data source, create, the checked pin change and checked retraction. Run the second fixture, including stale plans. Keep #3660 (Git sync) ownership separate.
4. **Medium - private release.** Hosted CI runs both CLIs against isolated disposable instances, checks saved plans, state and diagnostics for secret leakage, and packages checksummed private artefacts. Repeat plan, apply and no-change plan on empty test targets and check the audit records. No device effect is required.
5. **Later, one medium slice per family.** Add dynamic groups, profiles, declarations, ADE profiles and defaults, Settings and Homebrew policy only where public reads, import identity, ownership and checked writes exist. Reuse the fleet resource semantics. Do not infer write support from export or invent endpoints.
