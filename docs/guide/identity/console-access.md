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
already restricts who can use the application, an Owner can enable just-in-time
admission so an eligible new subject gets the Auditor role on first verified
sign-in. This does not give a role to a directory user with **No role** or
reinstate a disabled identity.

## Give people a role at the right source

Use a preset for the job: Owner for custody and account administration, Admin
for broader administration, Operator for day-to-day fleet operations, and
Auditor for read-only oversight. For example, Admins write and approve
scripts, and Operators run only approved ones: see
[managed scripts](../../device-administration.md#managed-scripts). These labels are not
substitutes for the server's checks. A route can require a capability, the actual Owner or Admin role, and
fresh proof. Custom roles use explicitly granted capabilities; a capability
with the same name as one held by an Owner or Admin does not make the holder an Owner or Admin.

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
`software.manage` and `scripts.manage`. Referenced custom roles can be renamed
but their capabilities remain immutable while in use.

For locally managed people, review role assignments in **People and roles**.
For directory-managed people, fix the group membership or mapping instead. The
server can recompute a directory user's role on later synchronisation, so a
manual assignment is not a lasting override.

## Limit access to device groups

In **People and roles**, choose **Scope** for a person and select **Selected
device groups** or **All devices (fleet-wide)**. An Owner can change an active
non-Owner's scope; an Admin can change the scope of an active person who is
neither an Owner nor an Admin. Confirm the change with the identity provider.
Owners are always fleet-wide.

Current published group membership decides every device list, count, filter,
search result, attachment, detail view and action. History follows the device
when it moves between groups, and pagination cursors recheck current membership
on every page. Group selectors and group summaries show only permitted groups
and their current members, while creating, changing or deleting group rules and
rosters stays fleet-wide. Changing to a group scope hides fleet-wide navigation.
Losing fleet-wide access revokes the person's read and fleet-configuration tokens
that require it. Restoring fleet-wide access does not revive them. Eligible agent
credentials remain active and follow their issuer's current group scope. A
group-limited Admin cannot manage tokens. See
[agent credentials](../../agent-credentials.md#fresh-authentication-and-the-grant).
If all selected groups are deleted, the person sees no devices until you assign another group or restore fleet-wide
access. Unverified MDM-to-agent links never widen access.

Group-limited readers can open device-backed reports, saved exports,
vulnerability views and conformance summaries calculated from their current
authorised devices without duplicate rows. Patch compliance, the vulnerability
trend, licences and policy revision exports, report recipients, report
schedules, external delivery, fleet audit and connections remain fleet-wide.
Saved export downloads recheck current group membership on access and refuse
snapshots that include devices outside the reader's current scope.
See [reports and saved exports](../fleet-assurance/index.md#capture-a-report-or-schedule-a-digest)
for the supporting permissions and download behaviour.

The role must have the permissions required for the action and cover its
targets. A fleet-wide action needs a fleet-wide role. A bulk action is refused
if any target is outside the permitted scope, including an excluded group. A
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

## Prepare scoped access before upgrading

Before upgrading to multi-role storage, an Owner can open **People and roles >
Upgrade access** while the installation is running. Reading the page changes
nothing. It lists every group-limited person, empty or dormant device-group
limits, directory accounts whose stored role has no matching winning mapping,
and every directory group mapping that needs a scope decision.

Permanently removed people remain visible under **Other limited people**.
Confirm the plan even if only removed people are listed. Their roles and
limits stay in history and grant no access. A disabled account that has not
been removed can return, so its role still needs review.

For each remaining limited Admin, choose explicitly before confirming: grant fleet-wide
Admin or replace the role while keeping their current device-group limit. For a
locally managed limited Admin, the page offers the ready-made **Limited
administrator** custom role with the 37 eligible capabilities from the
pre-upgrade Admin role and lists every dropped capability by name before saving.
Limited administrator drops access and governance changes, fleet configuration
planning, export and application, enrolment link management, remote MDM
operations, script management and software management. Some of these already
required fleet-wide access. Directory replacements with Operator or Auditor can
lose more; check the comparison for each person. A directory-controlled Admin
cannot take a local replacement: update their directory group mapping in
**Settings > Authentication** or grant fleet-wide Admin instead.

Directory mappings keep Admin, Operator and Auditor precedence between roles
and union scopes across equal-role winning mappings. If a mapping mixes
unrestricted and limited members, or limited members whose scopes cannot be
reproduced by union, split the directory group first. Confirming saves one
conversion plan and records `access.plan.confirmed` without changing live
roles, scopes or pending decisions.

## SCIM provisions people and groups

The directory uses its own SCIM bearer credential, not an agent credential or
a browser session. The bearer and group mappings belong to the active identity
provider connection. Rotating the bearer requires a browser session with the
`identity.manage` capability and recent confirmation from the provider. A person
changes a mapping in the same way. An Owner's agent credential can also change a
mapping, and the audit log names the credential. Keep the bearer in the directory integration's secret store.
A SCIM credential does not sign anybody in to the console.

Map directory groups to Admin, Operator or Auditor, in that order of
precedence when several apply. The directory cannot grant Owner or a custom role. If
the last mapping stops applying, the person stays active but loses console
access and their existing sessions and tokens end. To suspend a person for
good, also remove their assignment at the provider: an explicit SCIM
reactivation can reinstate a disabled directory user, but an ordinary profile
or group update cannot. See [directory users and console roles](../../local-control-plane.md#directory-users-and-console-roles)
for the effects of changing a mapping or replacing the connection.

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
