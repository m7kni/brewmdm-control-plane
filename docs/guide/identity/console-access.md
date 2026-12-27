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
**Settings > Authentication** can enable just-in-time admission. An eligible new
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
`software.manage` and `scripts.manage`. To change the capabilities of a custom role
in use, copy it in **Settings > People and roles > Roles**, switch the assignments
and mappings you intend to change, then retire the original when no references
remain. A mapping with no members and an assignment that covers no devices still
count as references.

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
each feature, not the scope of any one role. A fleet-configuration token needs
an active fleet-wide Owner or Admin issuer and remains limited to its own
scopes. Read-only API tokens still require the issuer's matching capabilities
and scope. Restoring access does not revive a revoked token.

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

Queued personal requests are rechecked against the requester, any agent
credential use and current published group membership before dispatch and retry.
Waiting requests close permanently if the requester loses access, the device
leaves their reach, the required approval ends or the request expires before
release. Restoring access later does not restart a closed request; submit a new
request instead. Work already released to a device keeps its receipt and runs to
completion, while a standing assignment follows its current published group
membership.

Scoped script runners (`scripts.run` with `fleet.read`) can open
**Library > Scripts** to see live approved revisions and run them on eligible
Macs inside their assigned groups, even when the approving assignment targets a
different group. List, detail, history and direct links omit drafts, script
bodies, unrelated assignments, unrelated group names and other devices' output.
Scheduled script runs and automatic retries stay tied to their assigned groups.

In **Signed packages**, Owners, Admins and fleet-wide Operators can install any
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

As an Owner or Admin, open **Library > Commands** and choose **Save a vetted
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
anybody in to the console.

An Owner or Admin can change a mapping with recent confirmation or use a full
agent credential. The audit log names the credential and its actual issuer.

In **Settings > Authentication**, open **SCIM provisioning** to map a directory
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

Choose a credential in **Settings > API tokens** according to the job.

- For masked reads, choose **New read-only API token**. See [read-only MCP](../../api/read-only-mcp.md)
  for the scopes each tool needs.
- For [fleet configuration](../../configuration-from-git.md), choose **New API token**
  and select the operations the job needs.
- For administration, **New agent credential** delegates the issuing Owner or Admin's
  current authority and limits. Moving between Owner and Admin keeps an eligible credential
  and changes its rights in either direction. Owner-only enrolment opt-ins are revoked
  with the credential when the issuer becomes an Admin. Losing both roles or disabling the issuer
  revokes it permanently, and restoring the role does not revive it. It can issue other
  tokens for its issuer without passing on optional permissions, and send destructive
  commands. Read [agent credentials](../../agent-credentials.md) before granting it.

Check the method and path in the [route inventory](../../agent-credential-routes.csv).
Some actions stay with a person: binding the emergency Owner or the identity provider,
changing sign-in admission, rotating the directory provisioning secret, completing a
browser confirmation, adding optional agent permissions and approving a credential's
request to reveal a FileVault recovery key. Existing read-only API tokens stay usable
while their issuer keeps the required capability and fleet-wide scope, including through
a custom role.
