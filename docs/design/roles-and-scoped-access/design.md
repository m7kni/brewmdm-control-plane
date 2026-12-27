---
kind: design
reader: contributor
design_status: approved
---

# Roles and scoped access

**Design record, approved.** It separates multiple role assignments (step 09)
from the expansion of Admin rights (step 10). For current behaviour, see
[Console identity and access](../../guide/identity/console-access.md).

[Custom roles and sensitive-value access auditing](earlier-design.md)
records the earlier design. Where the two differ, this record takes precedence, including for
delegation, multiple roles, group limits and automation. The earlier audit requirements still
apply where this record leaves them unchanged.

## Goals

A person may need to operate Macs in one group and audit devices across the fleet.
Each role assignment must keep its own device scope. The console, API and queued work
must reach the same decision. The storage change must preserve effective access.

| Role | Approved behaviour |
| --- | --- |
| Owner | Fleet-wide feature access plus the protected Owner actions |
| Admin | Fleet-wide feature access including policy activation, saved Homebrew checks and agent credentials, without protected Owner actions |
| Operator | Will use every settings form and see approved scripts for devices they can operate |
| Auditor | Will remain read-only and get reports for permitted devices |
| Custom | Will keep existing capabilities. Administrators can delegate six more capabilities |

## Non-goals

Device identity, script execution privileges, sign-in recovery and how devices report facts will stay unchanged. This proposal adds no ownership system for library drafts and no new sign-in method.

## How assignments work

A role assignment records the role, the devices it covers and the source of access.
An access group determines which devices a person can reach. Its published revision
is the saved membership used for that decision. An exclusion removes a group from
the requested targets.

The BrewMDM agent and an MDM enrolment can represent the same device. Only a verified,
unambiguous link can carry membership between them. An agent credential lets automation
act for its issuer. Actions that require personal confirmation need a fresh identity
check by the person.

An item assignment links library content to its targets. It remains live until removed
or ended. Personal requests depend on the requester's continuing authority. An
organisational policy remains in force until withdrawn.

## Design

A role defines **what** a person can do through named permissions called capabilities. Each role assignment defines **which devices** it covers. The service will select role assignments for the action, Postgres will check targets, and the service will recheck before delivery. For example, an Auditor across the fleet who is also an Operator in the lab will see every Mac but operate only lab Macs.

### How the server will decide

The [route inventory](appendix-routes.md) groups methods and paths by capability. A structural check tests the caller's role directly. The service will also use validated content and the stored object to identify the exact operation. Each operation will declare its capabilities and prerequisites together.

A **complete role assignment** supplies all those capabilities and covers the target. Each target needs one complete role assignment. Only navigation and session display may combine capabilities from different roles. Different targets in a batch may use different role assignments. A fleet-wide action needs a complete fleet-wide role assignment. Check personal confirmation, token limits and device eligibility separately.

#### Resolver

Within the service transaction, `internal/auth` will resolve the active person and any automation token. Using `internal/authz`, it will select role assignments supplying every required capability once per action. Pass the person, qualifying role assignment IDs, a system job flag and any API token limits to SQL. Never take these decisions from the client. Return the decision and matching role assignment and membership revision for audit.

Release A uses a common interface over the predecessor storage. Release B reads the actual
assignment ID in the resolver and the coverage view, not the user ID. Existing assignments
migrate with the same value for both IDs, but the person key is not the assignment key.
There is no compatibility view, dual write or live read of the predecessor tables.

* `access_restricted` will return false for a qualifying fleet-wide role assignment and true for group-only access or an empty set.
* `access_endpoint` will check the BrewMDM agent record. It will return true for fleet-wide access or current membership in an eligible assigned group, false for an empty set.
* `access_enrolment` will give the same answers for an enrolment. Use direct membership or a verified, unambiguous link to the BrewMDM agent record. An empty set returns false.

Add `access_group` to check a group and optionally a specific revision. Require fleet-wide access or explicit coverage of that group. For a fixed revision also check every recorded target against current access. Apply the same rule to exclusions. Overlapping membership alone is insufficient.

An empty set denies the action before SQL. A missing actor (SQL NULL) will always be refused. Represent authorised background work with an explicit system actor. A personal request must retain its person.

For lists, join `access_rows` to published membership once. Avoid duplicate devices and per-device role lookups. `internal/devicescope` will keep extracting path, list, group and body targets. A route requiring a role but lacking a target rule will refuse limited callers.

#### Membership and delivery

A new static group starts eligible. A dynamic group's published revision is eligible only if no branch uses the assigned person's directory group, department or job title and every referenced group has a known eligible published revision. A rule based on device reports can qualify. The server checks eligibility on assignment and refuses an ineligible replacement while the group controls access.

Warn administrators when device reports influence membership, including through another group. Editing a fact, link, rule or group that decides access takes fleet-wide access. Unrestricted people will retain their existing editing capabilities. Deleting the last group from a role assignment leaves it empty.

Filter rows and fields before search, counts, pagination and export. A filter requires access to its field. Recheck downloads and cursors. Return 404 for a missing or invisible object and 403 for a forbidden action. Reject a mixed batch in full. Identify failing targets only if every target is readable. Otherwise give the same refusal for hidden and missing targets.

A write and its access decision take effect together. Delivery uses the requester's current access. Check membership and any required approval when releasing work to a device, including cached work. A one-off request can only lose targets. A recurring request follows current membership each cycle. A move changes access to the device and its history on publication. Close personal requests that lose access. A closed request stays closed. Keep receipts for issued work. Organisational policies survive their author.

On lock contention retry once within the deadline. If still blocked, count a deferral and leave the request pending for the next check-in. Never release unchecked work. Mark expired requests as expired. Audit the actor, token use, role assignment, target and decision without secrets.

### What groups will cover

These capabilities each have at least one group-scoped use. A role still needs the capability and its prerequisites. A ring is a group of devices receiving updates together.

| Use | Capabilities |
| --- | --- |
| Devices and groups | `fleet.read`, `device-groups.read`, `endpoint.update.read`, `fleet.ring.read`, `fleet.ring.manage` |
| Device facts | `fleet.metadata.read`, `fleet.metadata.manage`, `fleet.metadata.redact`, `custom-attributes.read`, `custom-attributes.manage` |
| Device actions | `device-secrets.reveal`, `device.commands.cancel`, `diagnostics.manage`, `device.destructive`, `mdm.location.read`, `mdm.lost-mode.manage`, `mdm.remote-operations` |
| Start device work, inspect it and cancel it | `operations.create`, `operations.read`, `operations.cancel` |
| Read command history and run Homebrew commands | `commands.read`, `commands.run` |
| Invoke a saved Homebrew check | `vetted-commands.run` |
| Run an approved library script | `scripts.run` |
| Results | `policy.read`, `reports.read`, `vulnerabilities.read`, `conformance.read` |

Check every affected device before changing a campaign (a rollout to several devices) or schedule. Calculate reports, conformance results (how devices match policy), counts and downloads from permitted rows. Keep unfilterable snapshots, fleet audit, external service connections, report recipients, report schedules and external delivery fleet-wide because they can disclose or affect other groups.

### Libraries and settings

A library item is a stored profile, script or package. Its definition is the saved content. An edit will be local when at least one live item assignment exists and every live item assignment names a group covered by a complete role assignment for that edit. Otherwise the definition is shared, including when unassigned. Shared edits require fleet-wide access. Lock the item and check current and proposed item assignments together.

For example, an Operator for the lab can correct a form profile assigned only to the lab. If it also applies to the office, the Operator can choose **Save as a new item for my groups** where authoring is allowed. Create a new identifier and authorised item assignments in one transaction. Preserve the original and import restrictions.

**Settings.** Operators use `operations.create` for every settings form, including Mac privacy, system extensions, typed custom preferences and update delays. A fleet-wide setting requires fleet-wide access. For a raw profile or replacement, use `FromSettingsForm` on the content, including the latest stored revision under the identifier lock. A recognised form profile stays editable regardless of origin. Importing, replacing or restoring custom content, managing reusable data files and saving declarations that carry code require both `software.manage` and the Owner or Admin role.

Limited readers can open form definitions. They see saved documents and profiles assigned to reachable devices and only those devices' results. Hide drafts, other group names and unrelated revision history.

**Scripts.** Someone with fleet-wide `scripts.manage` will approve a script by saving an item assignment naming its exact latest revision, including interpreter, inputs and execution context. Any such live item assignment suffices. Someone with group-limited `scripts.run` and `fleet.read` will see approved revisions, required inputs and eligible counts. Hide other groups, drafts, bodies and unrelated output.

An office Operator may use **Run now** on an office Mac even if the only approval is in the lab. Check and audit approval and the requester's role assignment separately at queue and handoff for each requester. Another approval of the same revision suffices if one ends. Withdrawal of the last approval, replacement or archive ends dependent requests. A person with `scripts.manage` can also approve one request directly. Recurring group assignments and their retries follow the assigned group.

**Packages.** Owners, Admins and fleet-wide Operators may install any approved package on one Mac. People with limited access see only approved packages assigned or offered to reachable devices. For them, recheck that relationship per Mac on install, retry and result access. Catalogue edits and new offers remain fleet-wide. Approval for an installation script covers only that step.

**Software sources.** Adding or changing a Homebrew package source (a tap) requires only fleet-wide `software.manage`. Check install rights separately for an install. Check every Mac at delivery. Using an existing tap needs ordinary operation rights. Only Owners and Admins may import profiles, create or replace reusable data files or save declarations that deliver code. A declaration describes configuration for a device.

**Saved Homebrew checks.** Owners and Admins save, target and schedule these read-only commands. A custom role needs `vetted-commands.run`, `commands.run` and `commands.read` together on a complete assignment for each target. Refuse the whole run if a default device or pinned group target is outside current coverage. Filter results, history and skipped targets. Operators retain ordinary commands.

### People and automation

Admins can assign, change and remove Admin and lower roles, directly and through mappings. Apply the same ceiling to a mapping's effects as to a direct change. Only Owners may act on Owners or grant Owner, and no mapping can grant Owner. Refuse self-changes and loss of the last active Owner. Preserve fresh personal confirmation.

Step 10 adds these capabilities to Admin, enforced with the current fleet-wide role:

* Devices and policy: `device.approve`, `device.revoke`, `policy.activate`, `endpoint-secrets.manage` and `mdm.ade.manage`.
* Administration: `vetted-commands.manage`, `notifications.manage`, `brewfiles.manage`, `identity.manage` and `remediation.manage`.
* Exports: `audit.export`, `sbom.export` and `sbom.verifier-metadata.export`.

The separate server enrolment approval check (`approve_device_enrollment`) also admits Admin.

Only an Owner acting in person may bind the emergency Owner (the designated recovery identity) or the sign-in provider. Only people may change sign-in admission, rotate the directory provisioning secret, approve an agent credential's request for a disk recovery key or perform browser session actions (sign-in, inspection, refresh, sign-out and identity confirmation). Only people may add optional agent credential capabilities.

Owners and Admins will assign custom roles. Add six separately selectable capabilities to `Grantable()`, the list allowed in custom roles. Device secret reveal, pending command cancellation and diagnostics changes follow device scope. FileVault recovery key reveal is the exception and requires fleet-wide access. Running scripts requires fleet read. Managing scripts includes approval and requires run and fleet read. Managing software requires fleet read. Both management capabilities require fleet-wide access. Attaching package scripts requires both. Reject missing prerequisites. To change a role in use, copy it, switch references and retire the original when unused. Even an empty directory mapping counts as a reference.

A directory group selects people. Its mapping selects a role and device scope. In step 09 each distinct matching preset or custom role supplies one role assignment. Combine the scopes of mappings for the same role only. One fleet-wide mapping makes that role fleet-wide. Allow Admin, Operator, Auditor and active custom roles. Admin must be fleet-wide. Exclude Owner and the emergency Owner. Preview the local assignments that directory control will replace, not supplement. Reconcile changes atomically on the directory attached to the current sign-in provider. Losing the last mapping leaves no console role, even after sign-in.

Owners and Admins may issue agent credentials. Full access is the default and follows the issuer's current role and scope. Device secrets, enrolment profiles and single-use enrolment tokens remain off by default. An agent credential may administer tokens for its issuer. Child tokens cannot inherit optional capabilities. Preserve expiry limits, independent child revocation and rotation that retires the predecessor.

A confirmed Owner or Admin, or an agent credential for its issuer, may instead issue an API token with a fixed action list and device scope. Keep existing reads and fleet-wide configuration actions. Offer group-limited reads, approved package installs and approved script runs with only their supporting reads. Exclude generic writes, delegation and management. Once Owners and Admins have every feature fleet-wide, check active Owner or Admin status plus the API token's actions, scope, expiry and revocation. Until then check the issuer's actual capabilities and scope too.

Recheck at use and delivery. When an Owner becomes an Admin, their agent credentials continue with Admin rights. Losing both roles or becoming inactive revokes them. Revoke selected API tokens on loss of issuer eligibility. Existing read tokens keep working while the issuer retains the required capability and scope, including through a custom role. Include children of the same issuer. Promotion never expands a limited token. Reinstatement never revives revoked credentials.

## Upgrade

Follow the [stopped upgrade procedure](../../guide/self-hosting/upgrade-backup-restore.md#convert-to-role-assignments)
for preparation, verification and recovery.

**Release A.** The Owner reviews access and confirms any required plan in **People and roles >
Upgrade access** before stopping. Saving the plan does not itself change access.

**Release B.** Migration 323 reads the plan under lock without interactive input. It refuses an
unresolved limited Admin or a missing, stale or conflicting required plan. It compares each
person's role, source, evidence and scope in both directions before committing, including
fleet-wide people. Removed people appear only as comparison history. Close the temporary plan
page and routes. Switch the resolver, sessions, writers, credential checks and delivery to
assignments together. Invalidate stale sessions, recheck credential eligibility and recheck
pending work before resuming delivery.

B keeps zero or one role assignment per person and keeps a limited assignment with no groups
distinct from a fleet-wide assignment. Owner and Admin are fleet-wide, without added Admin
capabilities. Reader withdrawal remains Owner-only in Go. Keep Admin, Operator, Auditor
precedence and union matching scopes for the winning role only. A fleet-wide winning mapping
makes the result fleet-wide. The Owner's projected gains read in **People and roles** makes no
changes and B writes no release gains marker. B refuses startup before serving or changing
assignments if a committed multiple-role marker is present.

**Step 09.** Follow the [stopped multiple-role upgrade](../../guide/self-hosting/upgrade-backup-restore.md#enable-multiple-role-assignments).
Before serving, reconcile stored directory memberships and record the actual gains once with
an audit event and a durable completion marker. A subsequent start keeps the assignments and
marker even after audit retention. A B process waiting for the startup lock reads the committed
marker and refuses to start, as does a fresh B process. The lock does not stop already running B
nodes. Stop all of them before starting 09.

**Step 10.** Follow the [stopped Admin access upgrade](../../guide/self-hosting/upgrade-backup-restore.md#expand-admin-access).
In 09, **Release gains** only projects the expansion. Step 10 applies it before serving, for local
and directory Admins and their existing full agent credentials. Record the gains with a separate
audit event and completion record. Preserve the assignments created in 09. There is no activation
setting or separate approval. Older processes must stay stopped and will refuse on a committed 10
marker.

## Risks and accepted limits

* An interrupted access transaction rolls back if it has not committed. After B converts the schema, use its recovery cutoff above. Step 09 does not change the schema: the completion marker fences B instead. After 09 or 10 commits, repair forward.
* Membership joins can slow lists and contention can delay delivery. Measure both against the checks below. Device-reported facts can change access. Show the warning when choosing groups.
* An approval can support manual runs beyond its assigned group. Issued work cannot be recalled.
* An agent credential can perform nearly every action its issuer can perform. Show its capabilities at issue and offer a narrower API token. Conflicting mapping scopes can delay the upgrade until directory groups are separated.

## Comparison with common practice

The design follows the common device management model of assigning permissions to a role
and limiting that assignment to groups. Explicit coverage of exclusions prevents a caller
from changing the effective target through an excluded group.

Some systems combine permissions from overlapping roles. Here each target needs one complete
assignment for the action. Combining partial grants would let an audit role supply a missing
prerequisite for a change. Script approval also has a separate purpose. It certifies an exact
revision once so that teams can reuse it, while each team remains responsible for its targets.

## Alternatives considered

* One role with a scope per capability would lose which capabilities belong together for a joint action.
* A Go-only resolver would need to reproduce membership joins before pagination. SQL-only resolution would duplicate request validation and capability prerequisites.
* Dual writes or a compatibility view cannot represent several role assignments in the old single-role model.
* Freezing a limited directory person's old scope would create a second source of membership rules. The next synchronisation would replace it unless maintained indefinitely.
* Restricting manual runs to the approving group would require duplicate approvals of identical content for every team.
* Defaulting to selected API actions would omit newly introduced console actions from Owner automation until each token changed.

## Verification

Prove on the same data with 10,000 devices, 200 groups and 20 role assignments for one person that list p95 latency is at most 1.2 times the baseline measured before the change. Compare equivalent visible rows and inspect the query plan. Exercise a group move between queue and delivery, a contended check-in, the deferral counter and expiry. Verify that a fleet-wide Auditor cannot extend a lab Operator's actions, that an office Mac can run a lab-approved script and that a form-shaped import stays editable. Match the confirmed plan to the converted assignments and confirm a refused conversion leaves the old installation usable.

## Implementation plan

The [capabilities and routes](appendix-routes.md#roles-after-implementation) table shows the intended roles once all steps are complete. The step identifiers below stay the same throughout the appendices. Build in the order shown. Steps 11 to 13 may ship independently of release B once their prerequisites are in place. See the [storage design](appendix-schema.md) and [interfaces](appendix-interfaces.md). Pair each schema change with a migration and verify both fresh installations and upgrades.

To reduce the chain of database migrations, migration 321 lands step 01's additive storage together with step 14's three additive token tables (`access_token_limits`, `access_token_actions` and `access_token_groups`), which remain unused until step 14 ships. Release B's migration (migration 323) also includes step 10's `guard_reader_confirmation` role predicate update, while Go continues to restrict reader withdrawal to Owners until step 10 enables full Admin access.

| Build position | Step | Release | Depends on |
| --- | --- | --- | --- |
| 1 | 01 - Scope decisions | A | None |
| 2 | 03 - Custom roles | A | 01 |
| 3 | 02 - Upgrade plan | A | 01, 03 |
| 4 | 04 - Device access | A | 01 |
| 5 | 06 - Delivery checks | A | 01, 04 |
| 6 | 05 - Script library | A | 03, 04, 06 |
| 7 | 07 - Credential lifecycle | A | 01 |
| 8 | 08 - Assignment switch | B | 01, 02, 04, 05, 06, 07 |
| 9 | 09 - Multiple roles | After B | 08 |
| 10 | 10 - Admin access | After B | 08, 09 |
| 11 | 11 - Settings forms and assigned profiles | A onward | 03, 04 |
| 12 | 12 - Packages | A onward | 03, 04, 06 |
| 13 | 13 - Reports | A onward | 04 |
| 14 | 14 - API tokens | After B | 05, 07, 08, 10, 12 |
