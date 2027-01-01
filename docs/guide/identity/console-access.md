---
kind: guide
reader: operator
---

# Console identity and access

Use this guide to decide who can sign in, what they can do, and which work to
hand to automation. It describes the server composition in the checked-out
source, not what any particular installation has configured.

## Single sign-on proves identity, not authority

People sign in only through the OpenID Connect (OIDC) identity provider
configured at server startup. Choose **Sign in with organisation account**.
There is no local passkey sign-in or recovery path. To set up the first Owner,
follow the [first Owner sign-in runbook](../../runbooks/first-owner-bootstrap.md)
and keep the client secret in [deployment custody](../../operator-guide.md#oidc-custody).
Recover lost access at the provider.

BrewMDM identifies the person by the provider's issuer and subject in the
active connection, not by email or display name. Just-in-time admission is off
by default. Assign the provider subject in **People and roles** or provision
the person through the directory (SCIM) with a mapped group. If the provider
already restricts who can use the application, an Owner or Admin signed in to
**Settings > People and roles > Authentication** can enable just-in-time admission. An eligible new
subject gets the Auditor role on first verified sign-in. This does not give a
role to a directory user with **No role** or reinstate a disabled identity.

## Give people a role at the right source

Owners and Admins have fleet-wide access to every feature, including access
management, policy activation, enrolment, certificates, device administration,
settings and exports. Only an Owner can grant Owner or administer an Owner's
account. Binding the emergency Owner or the sign-in provider requires an Owner
acting in person. Actions can still require recent identity confirmation.

Use Operator for day-to-day fleet operations and Auditor for read-only
oversight. For example, Admins write and approve scripts, and Operators run
only approved ones. See [managed scripts](../../device-administration.md#managed-scripts).
Custom roles use explicitly granted capabilities. They do not confer the
actual Owner or Admin role even when they include the same capability.

Custom roles can delegate script execution (`scripts.run`, which requires
`fleet.read`), fleet-wide script management (`scripts.manage`, which requires
`scripts.run` and `fleet.read`), fleet-wide software management
(`software.manage`, which requires `fleet.read` and covers package catalogue
operations, caller-supplied application delivery, and adding or changing
Homebrew taps), device secret reveals (`device-secrets.reveal`, requiring
`fleet.read`; local administrator passwords and Activation Lock bypass codes
follow device scope while FileVault recovery key reveal remains fleet-wide),
pending MDM command cancellation (`device.commands.cancel`, requiring
`fleet.read`), and diagnostics level changes (`diagnostics.manage`, requiring
`fleet.read`; fleet defaults remain global). Operators and other callers with
`operations.create` can author and restore settings-form profiles (including
typed custom preferences, privacy preferences, system extensions, FileVault
and FileVault rotation schedules) within their authorised scope, and fleet-wide
callers with `operations.create` can set the iOS and macOS update delays with
recent confirmation. Raw profile imports, custom uploads, protected profile
replacements and custom restores stay reserved to fleet-wide Owners and Admins
with `software.manage`, alongside reusable data files and code-bearing
declarations. Attaching scripts to a catalogue package requires both
`software.manage` and `scripts.manage`. In **Settings > People and roles > Roles**,
the editor shows required permissions and prevents saving until you select them.
The usage column shows whether a role has an assignment or directory group mapping.
You can rename a role in use, but cannot change its permissions or retire it.
To change its capabilities, create a new role with the permissions you need,
switch the assignments and mappings you intend to change, then retire the original
when no references remain. A mapping with no members and an assignment that covers
no devices still count as references.

In **Settings > People and roles > People**, each role assignment shows its role,
source and device scope. A person can hold several distinct roles. A person with no
role cannot access the console. Add or edit assignments here for a locally managed
person. For a directory-managed person, change the directory group membership or
mapping instead. Local and directory roles never combine.

## Limit access to device groups

When editing a locally managed person's assignments, set the scope for each
role separately: **All devices (fleet-wide)** or **Selected device groups**.
Owners and Admins are always fleet-wide. For a limited assignment, choose an
Operator, Auditor or custom role. An Admin can assign, change or remove Admin
and lower roles for other people, and disable, reinstate or remove non-Owners.
Confirm the change with your identity provider. You cannot change your own
access or remove the last active Owner. The emergency Owner is managed separately.

Current published group membership decides every device list, count, filter,
search result, attachment, detail view and action. History follows the device
when it moves between groups, and pagination cursors recheck current membership
on every page. Group selectors and group summaries show only permitted groups
and their current members, while creating, changing or deleting group rules and
rosters stays fleet-wide. Navigation reflects the person's effective access for
each feature, not the scope of any one role. Links to fleet-wide pages and
settings require the corresponding fleet-wide access. Links from device panels
and empty results to other pages also depend on access to their destinations.
For example, group-limited readers do not see links to fleet posture, OS updates,
App Auto-Patch settings or the package inventory from those views. A group-limited reader
with `endpoint.update.read` or `diagnostics.manage` can still open Diagnostics
from Devices. The former permits scoped lookups; the latter permits scoped
overrides. In the active overrides table, device names link to device records
only when you have `fleet.read`; otherwise they remain text. The **Add a device**
link in migration and empty Compliance views requires fleet-wide `device.approve`.
If you cannot open it, ask an administrator who can approve devices to arrange
enrolment. For token limits, see
[automation credentials](#give-automation-a-separate-credential).

The search palette uses each page or setting's own access when showing results
and recent destinations. If your `fleet.read` grant is limited to groups, record
searches cover only devices and enrolments in your scope. Previously opened
records are hidden from recent results because their group membership has not
been rechecked.

Search accepts familiar terms for destinations as well as their names. It ranks
exact names and identifiers ahead of incidental matches, with retired records
after other results. Device results show their status and last seen time when
available. If the palette says **Some results may be missing**, a source failed
or its results are incomplete. Choose **Try again** or load more devices when
offered before treating the results as complete.

If all selected groups are deleted, the assignment remains limited and covers no
devices until you add another group or make it fleet-wide. Unverified links between
an MDM enrolment and the BrewMDM agent never widen access.

Group-limited readers can open device-backed reports, saved exports,
vulnerability views and conformance summaries calculated from their current
authorised devices without duplicate rows. Patch compliance, the vulnerability
trend, licences and policy revision exports, report recipients, report
schedules, external delivery, fleet audit and connections remain fleet-wide.
Saved export downloads recheck current group membership on access and refuse
snapshots that include devices outside the reader's current scope.
See [reports and saved exports](../fleet-assurance/index.md#capture-a-report-or-schedule-a-digest)
for the supporting permissions and download behaviour.

For each target, one role assignment must supply all permissions required for
the action and cover that target. The server does not combine partial permissions
from different assignments. For example, someone with fleet-wide Auditor and
lab-only Operator can read devices across the fleet but operate only in the lab.
Changing the Operator's groups does not change what the Auditor can read.
A fleet-wide action needs a complete fleet-wide assignment. A bulk action is
refused if any target is outside the permitted scope, including an excluded group. A
pinned group revision is accessible only while its recorded members remain within
current reach. After upgrading, restrict an integration using a scoped account to
permitted targets and excluded groups; otherwise its bulk requests are refused.
A request for an unreadable device can return 404; a readable device on which the action is forbidden can
return 403. When every target in a refused batch is readable, the response can
identify the targets outside the action scope.

Stored operations, campaigns and schedules resolve to their targets on read and
cancellation. A limited caller sees only permitted targets, counts and results,
and hidden group names stay absent. Cancelling, promoting or overriding a parent
operation, campaign or schedule requires current access to every affected
device.

Queued personal requests are rechecked against the requester, any credential
used and current published group membership before dispatch and retry.
Waiting requests close permanently if the requester loses access, the device
leaves their reach, the required approval ends or the request expires before
release. Restoring access later does not restart a closed request; submit a new
request instead. Work already released to a device keeps its receipt and runs to
completion, while a standing assignment follows its current published group
membership.

Scoped script runners (`scripts.run` with `fleet.read`) can open
**Configuration > Scripts and checks** to see live approved revisions and run them on eligible
Macs inside their assigned groups, even when the approving assignment targets a
different group. List, detail, history and direct links omit drafts, script
bodies, unrelated assignments, unrelated group names and other devices' output.
Scheduled script runs and automatic retries stay tied to their assigned groups.

In **Software > Catalogue > Signed packages**, Owners, Admins and fleet-wide Operators can install any
approved catalogue package on a Mac without a standing assignment or offer. A
group-limited person sees only approved packages assigned or offered to at least
one visible Mac, with device counts, delivery results and request history
filtered to their scope and deduplicated across overlapping groups. Each install,
retry and package script output request checks the live assignment or offer for
every selected Mac; a mixed selection changes nothing, and pending requests
close with `offer-ended` if the offer or assignment ends before release.
Catalogue edits, new assignments and new offers remain fleet-wide, exact
package-step script approval stays separate from manual script approval, and any
Homebrew install that adds or changes a tap still requires fleet-wide
`software.manage`.

For a group-limited API caller, `GET /api/v1/custom-attributes` requires the
sole query parameter `deviceId` with a canonical device UUID. The unfiltered
collection remains fleet-wide.

Scoped profile reads show only profiles, revisions and saved editor documents
assigned to at least one visible device, hiding unrelated group names, drafts
and other revisions while keeping static form schemas and configuration type
catalogues readable whenever the caller holds the matching read capability.
In-place edits to a library profile require every current and proposed
assignment to target named groups covered by the caller's editing assignment;
unassigned, device-targeted or fleet-wide items and items assigned outside that scope require fleet-wide editing
rights. A scoped caller can use **Save as a new item for my groups** to create a separate
identifier assigned only to their authorised groups. A custom source profile
still requires the authority reserved for protected profile replacements.

Dynamic groups whose rules depend on device-reported facts, directly or through
another group, display a warning in the group rule editor and in the scope
dialog because a device can change what it reports. Editing any fact, link,
rule or group that decides access requires fleet-wide access, while fleet-wide
administrators keep unrestricted editing.

## Use saved Homebrew checks

As an Owner or Admin, open **Configuration > Commands** and choose **Save a vetted
command**. Choose the default devices for the `doctor` check. Open the saved
check to assign groups or choose **Associate schedule** to link an existing
schedule. A group assignment pins its published revision; update the assignment
to use a newer revision.

A custom role needs `vetted-commands.run`, `commands.run` and `commands.read`
on one qualifying assignment for each target. Every default device and every
member of a pinned group must still be within scope when the check runs. The
server refuses the run if any target is outside that scope. Results, history
and skipped targets show only permitted devices. Operators can still run
ordinary commands from **Activity > Homebrew commands**.

## Review recorded access gains

As an Owner, open **Settings > People and roles > Release gains**. The page
shows two upgrade records: the additional directory roles from the multiple-role
release and the additional rights for local and directory Admins and their
existing full agent credentials from the Admin expansion. The Admin projection
on the preceding release was a preview. These are historical records, not a
live list of assignments. Check current roles and scopes in **People**.

The expanded rights take effect at startup with no setting, activation request
or separate approval. See the [stopped Admin access upgrade](../self-hosting/upgrade-backup-restore.md#expand-admin-access).

## SCIM provisions people and groups

The directory uses its own SCIM bearer credential, not an agent credential or
a browser session. The bearer and group mappings belong to the active identity
provider connection. Rotating the bearer requires a browser session with the
`identity.manage` capability and recent confirmation from the provider. Keep
the bearer in the directory integration's secret store. It does not sign
anybody in to the console. It has no scheduled expiry. Rotation immediately
ends the previous bearer's access, so update the directory provider with the replacement.

An Owner or Admin can change a mapping with recent confirmation or use a full
agent credential. The audit log names the credential and its actual issuer.

Concurrent SCIM group membership patches are applied one at a time against the
current stored membership. For a mapped group, the membership change,
role updates and provisioning audit record commit together. See the
[SCIM API reference](../../api/reference/scim.md) for the group routes.

In **Settings > People and roles > Authentication**, open **SCIM provisioning** to map a directory
group to Admin, Operator, Auditor or an active custom role. Choose which devices
that role covers. An Admin mapping must be fleet-wide. The directory cannot grant
Owner or take control of an Owner or the emergency identity.

Preview the change before saving. Check the assignments and device scopes each
person would gain or lose, including any local assignments the directory would
replace. When directory control takes over, it replaces the person's local
assignments rather than adding to them.

All matching groups on the active connection count. Mappings for the same
preset or the same custom role combine their device groups into one assignment.
If any of those mappings covers the fleet, that role is fleet-wide. A different
role keeps its own scope. Deleting a device group referenced by a mapping does
not make that mapping fleet-wide. Losing one matching directory group leaves any other
matches in effect. Losing the last match leaves no role, even after signing in
again.
See [directory users and console roles](../../local-control-plane.md#directory-users-and-console-roles)
for the effects on sessions, credentials and suspended people.

## Step-up keeps the existing session

Routine work uses the signed-in session. When a permitted action needs fresher
proof, confirm in the provider's sign-in window. You stay signed in to the
console and the form stays open. The provider must report a fresh authentication
time (`auth_time`) for the same subject. A cancelled or failed confirmation does
not run the action. Step-up does not grant a new role or revive an expired
session.

The same confirmation window covers sensitive actions you are allowed to take,
including FileVault recovery key and Activation Lock bypass code reveals. You
do not need a separate passkey assertion for each reveal. See [session and provider confirmation behaviour](../../local-control-plane.md#signed-in-sessions-and-provider-confirmation)
for session lifetime and elevation details.

## Give automation a separate credential

Choose a credential in **Settings > People and roles > API tokens** according to the job.

- For broad administration, open **New agent credential**. **Full access** is
  preselected for both Owners and Admins. A full [agent credential](../../agent-credentials.md)
  follows its issuer's current rights on routes open to automation. It can send
  destructive commands and issue other tokens for the same issuer without passing
  on optional permissions. Check the [route inventory](../../agent-credentials.md#check-a-route)
  for actions that still require a person.
- For a routine job that needs only certain device reads, package installs or
  script runs, [choose selected actions](#issue-an-api-token-with-selected-actions)
  instead of **Full access**.
- For masked reads with legacy scopes, choose **New read-only API token**. These
  tokens still require the issuer's matching capabilities and fleet-wide scope,
  including through a custom role. See [read-only MCP](../../api/read-only-mcp.md).
- For [fleet configuration](../../configuration-from-git.md), choose **New API token**
  and select the scopes the job needs. Export, plan and apply remain fleet-wide and
  require an active fleet-wide Owner or Admin issuer. These scopes are separate
  from selected actions and cannot be combined with them.

### Issue an API token with selected actions

1. As an active Owner or Admin, open **Settings > People and roles > API tokens > New agent credential**
   and switch from **Full access** to selected actions.
2. Name the token, choose an expiry and select only the actions the job needs.
   Include the supporting reads below. Choose the fleet or eligible device groups.
   Policy reads require the fleet.
3. Submit the form and confirm your identity with your provider. Save the secret
   in the automation client's secret store before closing the one-time disclosure.
   Send it as a bearer token over HTTPS, not as a browser cookie or in a URL.

A full agent credential can also issue a selected API token for its own issuer.
An Operator, Auditor, custom role or selected API token cannot issue one. A
selected token cannot manage credentials, sign in to the console, grant optional
agent permissions, change configuration, approve content or submit generic
operations. Choosing the fleet changes the devices in reach, not this list of actions.

| Action | What the token can do | Also select |
| --- | --- | --- |
| `fleet:read` | List and read device and MDM enrolment records. | None |
| `policy:read` | Read policy on the supported routes, fleet-wide only. | None |
| `vulnerabilities:read` | Read vulnerability findings and supported filtered views. | None |
| `scripts:read` | Read summaries and details of approved scripts and the token's own permitted results. | `fleet:read` |
| `scripts:run` | Run an approved script revision on eligible devices. | `fleet:read` and `scripts:read` |
| `packages:read` | Read approved catalogue summaries, item details and visible status. With a group limit, items must be assigned or offered to a reachable device. | `fleet:read` |
| `packages:install` | Install an approved package on one eligible Mac. With a group limit, the package must be assigned or offered to that Mac. | `fleet:read` and `packages:read` |

A token with `scripts:run` can schedule a one-off run, but selected-action tokens cannot list or
cancel scheduled requests. Use an eligible browser session or full-access agent credential for those
actions. See [scheduled script runs](../../device-administration.md#schedule-a-one-off-script-run).

Actions must be present on the token even when they're prerequisites for another
action. Each operation still needs all its required permissions on one qualifying
role assignment for the target. The [API reference](../../api/reference/access.md)
describes `actions` and `scope`, which replace `scopes` for this token type. The
[MCP endpoint](../../api/read-only-mcp.md) exposes supported reads only.

A script approval covers the exact revision, independently of which Macs the token
can reach. An approval for one group can support a run in another. The token still
needs access to the target and cannot give one-off approval to an unapproved revision.
A retained **Not started** result for an expired request is visible to the token
that requested the run, provided the script revision remains approved and the
device is in scope. Another token from the same issuer cannot read that result
unless it also requested the run.

### Review, rotate or revoke a selected token

In **Settings > People and roles > API tokens**, review the token's actions, device scope and expiry.
Select **Show API token audit log** to search or filter recent activity. The log
records actions at the time of each event and attributes use to the issuer and
credential, without recording the secret. Device groups and expiry reflect the token now.

A group-scoped token follows current published group membership. It loses access
when a device leaves all its selected groups. If the last group is deleted, the
token covers no devices. It does not become fleet-wide. The server rechecks the
token, issuer and targets before dispatching queued work. Revocation or expiry
can stop work still waiting for dispatch, not work already released.

The issuer must still be an active Owner or Admin at use and rotation. Losing
eligibility revokes the token. Promotion does not add actions or groups, and
reinstatement never revives a revoked token. Use **Rotate** to replace the secret
without widening the token's actions or device scope. Update the client before
the old token expires. To change the actions or scope, issue a new token and revoke
the old one after switching the client. Use **Revoke** when access must stop now.
