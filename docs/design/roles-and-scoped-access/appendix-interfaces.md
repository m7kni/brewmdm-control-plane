---
kind: design
reader: contributor
design_status: approved
---

# Access interfaces and route changes

**Design record, approved.** It distinguishes the assignment conversion, multiple roles
and later changes. For current behaviour, see
[Console identity and access](../../guide/identity/console-access.md).

This appendix belongs to [Roles and scoped access](design.md). Numbers refer to the [implementation plan](design.md#implementation-plan).

The [storage appendix](appendix-schema.md) defines the SQL functions. The [route inventory](appendix-routes.md) groups the API operations affected by the design.

## 01 - Decide one action

Keep the existing Principal timing and identity fields and resolver entry points. Replace scalar Role, CustomRoleID, RoleRevision and Capabilities with Assignments. A returns at most one, identified by the user ID. B reads at most one using the stored assignment ID. Only 09 admits several. No role means no assignment. In internal/auth add the following declarations. Define Operation, Requirement and WithOperation together in operation.go. Callers outside the package use the auth qualifier. Use the existing types from authz, devicescope, pgx and uuid.

```go
type Assignment struct {
    ID uuid.UUID
    Role authz.Role
    CustomRoleID uuid.NullUUID
    RoleRevision int64
    Capabilities authz.CapabilitySet
    Limited bool
}
type Principal struct {
    UserID uuid.UUID
    Assignments []Assignment
    observedAt time.Time
    oidc oidcProvenance
}
type Actor struct {
    Principal Principal
    SystemJob bool
    Purpose string
    TokenUse uuid.NullUUID
    TokenGroups []uuid.UUID
}
type Requirement struct {
    All []authz.Capability
    Presets []authz.Role
    PersonOnly, Fresh bool
}
type Operation struct {
    Key string
    AnyOf []Requirement
}
type Evidence struct {
    Target devicescope.Target
    Assignment, Group, Approval, TokenUse uuid.NullUUID
    PublishedRevision int64
}
type Verdict uint8
const (
    Deny Verdict = iota
    Invisible
    Permit
)
type Decision struct {
    Result Verdict
    Qualified []uuid.UUID
    Evidence []Evidence
}
func WithOperation(ctx context.Context, op Operation, targets ...devicescope.Target) context.Context
func Decide(ctx context.Context, tx pgx.Tx, actor Actor, op Operation, targets ...devicescope.Target) (Decision, error)
func QualifyForList(ctx context.Context, tx pgx.Tx, actor Actor, op Operation) ([]uuid.UUID, error)
func (p Principal) NavigationCapabilities() []authz.Capability
func (store *Store) DeviceGroupScope(ctx context.Context, sessionToken []byte, op Operation, targets ...devicescope.Target) (devicescope.Verdict, error)
```

The HTTP boundary passes the operation into DeviceGroupScope. The service repeats the decision on locked stored targets after decoding. An unset operation, empty alternatives or an empty clause without a preset denies. An explicitly structural clause names its allowed presets. Check prerequisites, principal type and confirmation before matching. Each clause is an AND. Choose the branch from the validated action, including any stored content. Never try a weaker action after a failed stronger one.

| Caller | A transition | From B |
| --- | --- | --- |
| Require helpers for a global operation | Keep signatures. Require one complete fleet-wide assignment. Replace direct scalar checks, including fresh native and agent credential paths. | Same test over the list |
| Targeted handlers and services | Add a typed operation and targets to the transaction context at the boundary, e.g. `WithOperation(ctx context.Context, op Operation, targets ...devicescope.Target) context.Context`. Require helpers reuse Decide, also checking the capability passed to them. Without context require global coverage. | Re-resolve under the service lock. A batch may use a different complete assignment per target. |
| Lists and searches | QualifyForList requires one complete assignment per returned row. Use access_rows before joins that count or page. No qualifying assignment denies. An empty limit returns no rows. | Same query. Recheck fields, linked records, downloads and cursors. |
| Navigation and session | Union capabilities only inside NavigationCapabilities. Permit callers only in session projection and navigation code. Guard with a Go AST call-site test. | Return assignments individually alongside the display union. Never use the union in a service, token or job. |
| Scheduled jobs | Only the internal dynamic app removal job and an assignment-backed standing script retry can set SystemJob for their own operation. Require matching Purpose, zero user and no token or IDs. Never infer this from a null requester. | Recheck that the standing policy is still live. Personal schedules retain the original creator. |
| API tokens | Resolve issuer and use record in the transaction. Check each scope against a complete assignment. | 09 tests remaining assignments, 14 intersects selected actions and token groups. |

Pass sorted, distinct qualifying assignment IDs only. Prefer the lowest matching assignment ID then group ID for evidence. Check the current published revision and verified correlation in the same transaction. No targets means global. An empty submitted batch is invalid. Missing and invisible items both yield 404. A forbidden operation yields 403. A denied batch writes nothing. Redact identifying failures unless every target is readable. A storage error returns an error, never Permit.

### SQL contracts

New names avoid overloads while A and its predecessor coexist. Leave the three old functions untouched in A, for compatibility during the transition. Move all action callers in 01. Use `access_rows` in a once-evaluated subquery with EXISTS on published membership. Capture EXPLAIN ANALYZE before 01 and after 01 and 08. Check for one scope scan, never one assignment scan per device.

```sql
CREATE FUNCTION access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS TABLE(assignment_id uuid,fleet boolean,group_id uuid) LANGUAGE sql STABLE PARALLEL SAFE
CREATE FUNCTION access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
CREATE FUNCTION access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
CREATE FUNCTION access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
CREATE FUNCTION access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE
```

### Selecting capabilities

Unlisted single-capability operations keep their declared capability and prerequisites. Keep existing confirmation, route principal restrictions and extra agent credential requirements unless explicitly changed. In route_authority_manifest.go add an operation key per branch and AnyOf clauses. Test both that each route exhausts its operations and that choosing a body, stored kind or method never drops a clause.

| Operation or variant | All required on the same assignment |
| --- | --- |
| Catalogue proposal detail | catalogue.requests.read + policy.read |
| Agent rollout and retry | approve_device_enrollment + device-groups.manage, with the administrative preset |
| Migration wave activity | mdm.ade.manage + device-groups.read |
| Group setting overlaps | fleet.read + device-groups.read, also operations.read with a layer assignment |
| Export list, creation and download | fleet.read plus the model capability below. Filter each list row independently. |
| Devices, installed packages, package rollups, licences | fleet.read |
| Operation outcomes, policy revisions, vulnerability findings, compliance posture devices | Add operations.read, policy.read, vulnerabilities.read or reports.read respectively |
| Remote operation | mdm.remote-operations for ordinary commands. Also device.destructive for destructive commands. DeviceConfigured requires the administrative preset. Preserve agent credential and confirmation checks. |
| Add or change a tap | Fleet-wide software.manage alone, including on the direct tap route. No operations.create prerequisite for the tap. |
| Operation, schedule or campaign | Check operations.create for the underlying install. Where it adds or changes a tap, check software.manage for that change on every affected Mac. |
| Declaration save or upload, profile, layer assignment or revision | operations.create. Add software.manage and Owner or Admin for executable declarations, library imports, custom files, custom replacements and reusable data. |
| Typed custom preferences, privacy, system extensions, FileVault and update delay screens | operations.create. Enforce the validated typed builder on the server. Global delays require fleet-wide coverage. |
| Form save, form restore and rotation schedule | operations.create with current and proposed assignments, plus the existing FromSettingsForm test on raw replacements |
| Package script attachment | software.manage + scripts.manage + scripts.run + fleet.read, fleet-wide |
| Step output or approved Run now | fleet.read + scripts.run. A one-off approval also needs scripts.manage. |
| Approved package installation | operations.create + fleet.read. Only limited access needs an offer or assignment per device. Owner, Admin and fleet-wide Operator may install any approved package on one Mac. |
| Run a saved Homebrew check | vetted-commands.run + commands.run + commands.read. Recheck every default device and pinned group target at use. Filter results, history and skipped targets. |
| Save, target or schedule a saved Homebrew check | Fleet-wide vetted-commands.manage and the Owner or Admin preset. |
| Fleet configuration | An active fleet-wide Owner or Admin. For an existing fleet-configuration API token, also check its exact scope. Existing read-only API tokens still need the issuer's matching capability and coverage. |
| Token mint, rotation | access.mutate plus every requested action's capability and issuer rule. Full agent credential issuance requires an active Owner or Admin in 07. Recheck the issuer's actual authority at use and delivery. |
| Tool invocation | Match the requested read tool to fleet.read, vulnerabilities.read or policy.read. Refuse an unknown tool. |

### 03 - Additional scoped capabilities

Move device-secrets.reveal, device.commands.cancel and diagnostics.manage into Grantable alongside the three script and software capabilities. Apply fleet.read to each. Device secret reveal retains existing confirmation and opt-in checks. Diagnostics defaults remain fleet-wide. Use the device or enrolment path, or explicit group for group diagnostics. Cancellation resolves the stored command and enrolment. No new routes.

### 02 - Upgrade role

GET /access/upgrade-plan returns limitedAdministrator with name, capabilities, conflictingName and existingRoleId, and lostCapabilities by person. Calculate by intersecting the Admin permissions before step 10 with the custom role capabilities in step 03. Exclude `scripts.manage` and `software.manage` because both need fleet-wide access. The result has 37 capabilities. POST /access/upgrade-plan/replacements accepts expectedVersion and userId. An Owner with fresh confirmation or their full agent credential creates or reuses the exact active custom role, changes one local subject through the existing lifecycle service, retains the group limit and returns the new plan with 200. Reject name conflicts, a full role catalogue, stale versions and directory-controlled subjects with 409. Offer the existing role editor for a narrower role. Perform this resolution before confirming. The confirmed mapping plan itself has no effect in A. Remove the replacement route in B.

## 06 - Handoff

In internal/secrettarget add the first function. In internal/auth add the remaining types and function. Keep per-product approval checks in their packages. Run them inside the same savepoint before releasing work.

```go
func TryLockGroupDelivery(ctx context.Context, tx pgx.Tx) (bool, error)

type Handoff uint8
const (
    Defer Handoff = iota
    Allow
    Close
)
type Pending struct {
    RequestID, UserID uuid.UUID
    TokenUse uuid.NullUUID
    Operation Operation
    Target devicescope.Target
    ExpiresAt time.Time
    SystemPurpose string
}
type Delivery struct {
    Result Handoff
    Reason string
    Evidence Evidence
}
func CheckDelivery(ctx context.Context, tx pgx.Tx, p Pending, deadline time.Time) (Delivery, error)
```

Use a read-committed fetch. For each entry start a savepoint. With a device already locked, acquire only NOWAIT locks. Take the singleton lease with `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE NOWAIT` before reading membership. Lock user, assignments, custom roles, token, approval and request in that order, IDs ascending within each class. Hold successful locks through commit. Re-read membership in a later statement. Writers take the exclusive lease before membership changes. Reuse managedscript/work.go's NOWAIT pattern and cohort/fence.go's bounded jitter. Move the `rightsOf` work into `CheckDelivery`. Keep `checkRequester` as the savepoint adapter and `standingWork` as the loop over requesters. A shared run can proceed once for surviving authorised requesters.

Use the earlier of the fetch deadline and 100 ms from entry. PostgreSQL 55P03 means busy. Roll back the entry savepoint before retrying. The fetch owner retries once after 10 to 50 ms jitter if time remains, with a fresh savepoint and fresh reads. Bound each statement with the remaining budget. Roll back an unavailable or timed-out entry and continue. Never cancel the outer transaction for an entry timeout. A missing lease or storage error counts as unavailable. Failure to recover the transaction aborts the fetch. Increment `brewmdm.delivery.deferred` once per exhausted entry with reason busy, timeout or unavailable. Next check-in owns the next attempt. No request or device labels.

| Result | Operation target | Script closed_reason | Package closed_reason | Audit |
| --- | --- | --- | --- | --- |
| Allow | offered | open | open | access.delivery.decision allowed, retain original offer events |
| Defer | unchanged | unchanged | unchanged | counter only |
| Close, outside scope | target-authority-revoked | scope-ended | scope-ended | access.delivery.decision scope-ended |
| Close, requester or credential lost | target-authority-revoked | requester-ended | credential-ended | access.delivery.decision requester-ended or credential-ended |
| Close, last approval withdrawn or superseded | inapplicable | approval-ended | offer-ended for withdrawn delivery | access.delivery.decision approval-ended or offer-ended |
| Close, archived script | inapplicable | archived | inapplicable | access.delivery.decision archived |
| Close, expired before release | expired | expired | expired | access.delivery.decision expired |

Write the package closure time and script completed_at with the reason. Check expiry before release and again after retry. Never rewind already issued work or replace its receipt. Preserve the command state machine for acknowledged or running work. Queue and handoff evidence for scripts name the exact approval and target assignment independently.

## Request contracts

Paths omit /api/v1. New reads return 200 and writes 200 with the new projection unless specified. Preserve successful response status and body for existing operations. Use strict JSON, reject unknown or duplicate keys and duplicate IDs with 400. Use 401 for missing or expired credentials, 403 for missing authority or confirmation, 404 for hidden objects, 409 for stale input, conflicting assignments or a final Owner, 503 for unavailable storage. Keep existing browser origin, CSRF, replay and confirmation requirements. Each route goes in both authority inventories, the scope classifier, OpenAPI and console client. Existing routes without new fields keep the original wire shape.

A Scope is `{"kind":"fleet"}` or `{"kind":"groups","deviceGroupIds":[]}` with a set of UUIDs. A role choice has exactly one of role (preset) or customRoleId (UUID) and a required scope. An assignment set is `{"assignments":[...],"expectedVersion":"..."}`. Version is the SHA-256 hex digest of the canonical current projection including ordered sources and groups. The plan uses the current snapshot, excluding changes the request is proposing. Recompute under locks. Names, email addresses, bearer material and identity claims stay out of audit data.

| Step and route | Body or response | Authority and target |
| --- | --- | --- |
| 02 GET /access/upgrade-plan | No body. Return version, confirmed, limited people, mappings including proposed scopes, blockers and membership conflicts. | Only an Owner or their full agent credential can read the plan. Extract projection before mutation checks in PreviewGroupMapping. ErrLastOwner is a blocker, never a reason to omit a person. |
| 02 PUT /access/upgrade-plan | expectedVersion, confirmed=true, mappings array of connectionId, externalGroupId and scope. Replace one plan. Return updated projection. | Fresh Owner, global. A full agent credential acts for Owner. Reject drift, incomplete choices and any unequal effective result. |
| 08 Remove obsolete routes | Remove the plan read, confirmation and replacement operations, PATCH /access/users/{userId} and PUT /access/users/{userId}/device-group-scope. No replacement aliases. | Old paths unmounted in B. |
| 08 GET /access/users | Return assignments with id, source, role choice and version alongside unchanged person fields. | access.read, global |
| 08 POST /access/users | Existing exclusive subject or email choice plus one role choice. | Fresh access.mutate, global. Standalone preassignment stays single. |
| 08 PUT /access/users/{userId}/assignments | Assignment set. B requires exactly one local choice. 09 allows several distinct roles. | Fresh access.mutate, global. Reject self, emergency, directory-controlled and unauthorised Owner changes. |
| 08 POST /access/users/{userId}/lifecycle | action is disable, reinstate or remove. Return 204. | Same ceiling as assignment changes. Lock the subject and surviving Owners. |
| 08 POST /scim/group-mappings/preview | externalGroupId plus role choice. Return version and before/after by person. In 09 preview assignment sets, including local assignments replaced by directory adoption. | identity.manage, global. 08 allows Admin, Operator or Auditor. 09 adds active custom roles via `customRoleId` instead of a preset `role`. |
| 08 PUT /scim/group-mappings/{externalGroupId} | role choice and expectedVersion from preview. Resolve active connection on server. | Fresh identity.manage. Same role choices. Reject a change touching a protected person. |
| 08 GET /access/release-gains | No body. In B return projected gains for 09 only. In 09 return recorded gains for 09 and projected Admin and credential gains for 10. | Global Owner. Read-only in both releases. No activation route. |
| 10 GET /access/release-gains | Return the recorded gains for 09 and 10. The Admin record identifies the affected fleet-wide assignments and counts eligible credentials, without token identifiers. | Read-only. No activation route. |
| 11 `GET /mdm/builder/types` and `GET /mdm/builder/types/{family}/{schema}` | Return the type list or a static descriptor without device data. | Require `fleet.read` on a qualifying assignment. Check saved content separately. |
| 11 GET /mdm/builder/library and POST /mdm/builder/library/search | Existing query or search body. Return assigned profile rows only for limited readers. | fleet.read, visible devices through live assignments |
| 11 GET /mdm/builder/profiles/{profileId}/revisions | Existing pagination. Limit to assigned revisions. | fleet.read, visible devices |
| 11 GET /mdm/layer-assignments, /mdm/layer-assignments/{assignmentId} and /mdm/layer-assignments/{assignmentId}/members | Existing query. Visible members and results only. | operations.read, resolve assignment then device membership |
| 11 GET /mdm/profile-editors/{form}/schema | filevault, pppc and sysext definitions, no device data | operations.read. Use QualifyForList for static editor metadata. Require a nonempty qualifying assignment list, even if it covers zero devices. Never return stored documents here. |
| 11 GET /mdm/profile-editors/{form}/{documentId} | Same forms. Resolve the saved revision and filter its assignments and results. | operations.read and a visible assigned device. Return 404 for an invisible document. |
| 11 POST /mdm/profile-editors/custom-preferences | enrolmentId, displayName, profileIdentifier, domain, values and optional valueTypes. Keep typed validation. | operations.create, enrolment and current assignments |
| 11 POST /posture/ios-update-delay and /posture/macos-update-delay | Existing delay inputs and confirmation. | operations.create, fleet-wide |
| 11 POST /mdm/profiles | Keep upload shape. A file import uses the import operation, a recognised settings submission follows the form operation. | operations.create. Imported or custom content also requires administrative preset and software.manage. |
| 11 POST /mdm/profiles/library/{profileId}/revisions | Keep raw replacement restricted. | Administrative preset, operations.create and software.manage. Lock identifier and latest revision. |
| 11 POST /mdm/profiles/library/{profileId}/form-revisions | expectedRevision integer, settings object validated and rendered by the existing form builder, reinstall boolean, groupIds UUID array, copy boolean. Return 201 with profileId and revision. | operations.create. Render settings on the server. A copy gets a new identifier. No raw file input. |
| 11 POST /mdm/profiles/restore/{enrolmentId} | Existing restore input. Use FromSettingsForm on both requested and latest content, regardless of how the file arrived. | Require operations.create. If either revision is custom, also require software.manage and Owner or Admin on the same assignment. |
| 14 POST /access/api-tokens | Existing name, expiresAt and scopes **or** name, expiresAt, actions and scope. Return 201 and the secret once. | Fresh Owner or Admin or full agent credential for its issuer, global. Owners and Admins can issue full agents. Reject mixed forms and unknown or missing prerequisites. |
| 14 GET /access/api-tokens and POST /access/api-tokens/{tokenId}/rotate | No new input. Project `actions` and `scope` for selected tokens. Preserve actions and device scope on rotation. | Existing listing and same-issuer rotation checks plus current eligibility. |
| 14 GET /access/api-token-audit-events | No new input. Project selected action evidence, scope and expiry without bearer material. | Existing audit access checks. Selected tokens cannot inspect token audit. |

In 08 add `access.ApplyReleaseGains(ctx context.Context, pool *pgxpool.Pool) error` and call it once per process after migrations, before workers, synchronisation or HTTP start. B has no due transitions. Run due releases in order in one transaction under a common transaction advisory lock. Check access_release_gains after acquiring the lock. From 08 onward refuse startup before serving or launching workers if a committed marker exceeds the binary's supported release. In particular 08 refuses a 09 marker. Stop and keep all 08 nodes down before starting 09. Mixed-version operation is unsupported. Skip completed versions. In 09 retain pre-change winners, lock affected people in ID order, recompute every directory person from current memberships on the active connection and persist all distinct roles and unioned scopes, including removals. Recheck sessions, credentials and queued work. Compare with saved winners. In 10 compare old and new Admin rights for direct and mapped holders, including eligible full agent credentials. Do not recompute or replace assignments already reconciled in 09. For each due version write access.release.gains, then insert the matching marker, gains and UTC time. Commit before serving. Roll back and fail startup on error. A waiting node rereads the markers. Retention may remove the audit row alone. The GET reads actual gains from the marker and projections from the same comparison without writes. No activation setting.

### 13 - Report types

Require reports.read for the report, check field capabilities before filtering and use the current target for each row. Generate JSON and CSV from one filtered relation. Never serve a saved fleet artefact to a limited caller.

| Type | Limited result and data boundary |
| --- | --- |
| compliance-posture | Recompute from visible device verdicts, require policy.read |
| software-inventory | Visible inventory only, require fleet.read |
| policy-violations | Visible violations only, require policy.read |
| operation-outcomes | Visible operation targets only, require operations.read |
| endpoint-update-variants | Visible endpoint rows only, require endpoint.update.read |
| patch-compliance | Fleet-wide. Withhold historical cohort aggregates and deadlines. |
| title-patch | Visible enrolment and assignment pairs only, require fleet.read |
| custom-attributes | Visible current rows and permitted fields only, require custom-attributes.read |

### 14 - Selected actions

Use `scope.kind` of `fleet` or `groups`. Omit `deviceGroupIds` for fleet scope. Group scope requires eligible device group IDs at issue. If all those groups are later deleted, return `deviceGroupIds: []`, not fleet scope.

No implicit actions. Require exactly the supporting reads shown for a write. Additional independent reads must be explicit. Offer no configuration, management, delegated approval or generic operation action. Keep existing fleet-config:export, fleet-config:plan and fleet-config:apply on the existing fleet-wide scope path.

| Action | Operations permitted | Also require |
| --- | --- | --- |
| fleet:read | GET /devices, /devices/{deviceId}, /mdm/enrolments and /mdm/enrolments/{enrolmentId} | fleet.read |
| policy:read | Existing policy read routes and matching read tools, fleet-wide only | policy.read |
| vulnerabilities:read | GET /vulnerabilities and its permitted filtered sublists and matching read tools | vulnerabilities.read |
| scripts:read | Approved script summaries, detail and own permitted results | fleet:read, scripts.run |
| scripts:run | POST /scripts/{scriptId}/runs for an approved revision | fleet:read, scripts:read, scripts.run |
| packages:read | Approved catalogue summaries, item and visible status. Filter to assignments or offers for limited access. | fleet:read, fleet.read |
| packages:install | POST /mdm/package-catalogue/items/{itemId}/install for one approved target | fleet:read, packages:read, operations.create |

The Model Context Protocol (MCP) stays read-only and may call only an already registered read tool with the matching action and same row filter. Refuse selected token use for every path outside this table. Reject policy:read with a group limit. New tokens require a current Owner or Admin. Legacy read tokens continue while the issuer has complete coverage and matching capabilities. Never turn an optional agent credential permission into an API token action.
