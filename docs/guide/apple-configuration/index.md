---
kind: guide
reader: operator
---

# Apple profiles, declarations and OS updates

This guide describes the control-plane source, not a deployed service or a
live-device qualification. Keep three questions separate: what did you
configure, what can this enrolment receive, and what has the device reported?

## Profiles: choose the configuration, not the delivery route

Open **Configuration > Profiles and declarations** to build a profile or use **Import** for an
unsigned `.mobileconfig`. See [raw profile upload](../../mdm-profile-upload.md)
for the format and ownership rules, and
[profile layering](../../mdm-profile-layering.md#selection-and-conflict-rule)
for how overlapping assignments select a winning claim.

Choose **New configuration** to open the builder. Its **Starting points** offer
reviewed Mac configurations for FileVault, Firewall, Gatekeeper and Passcode.
Each opens in its editor for you to review before saving or assigning it.
The Passcode starting point is a declaration; the others are profiles.

For an optional on/off setting, choose **Not set**, **On** or **Off**. **Not set** omits
the setting; where Apple's default is known, the builder shows it beside that choice.
Choose **On** or **Off** to save an explicit value. Required on/off settings use a checkbox.

When a declaration cannot be opened for editing, the builder can explain why. For a
configuration published through a group, edit its workload from the group assignment.
Configurations with protected values and configurations the builder does not support
cannot be opened in that editor.

On an eligible profile's detail page, choose **Save as a new item for my
groups** to create a profile with a new identifier for selected static groups.
The action requires `operations.create`, `operations.read` and
`device-groups.read`. It is offered for a non-retired library profile with one
payload, except custom preferences.

The dialog loads the saved revision's settings and scope. Review the JSON and
select your groups before saving. A successful read of the saved profile is audited. If the
saved settings are unavailable or cannot be copied safely, the dialog reports
that nothing changed and prevents saving. This includes profiles with sensitive
fields, masked values or credential references. Choose another eligible source
or create a configuration separately. BrewMDM treats the copy as a new profile
for delivery to eligible devices, so there is no reinstall choice. The original
profile and its assignments stay unchanged.

### Review targets before publication

In the builder's targets step, review the direct devices and their platform
checks. An incompatible direct target blocks a new assignment; remove it or
choose another configuration. When the platform or version cannot be checked,
the review shows an unknown result. A platform match is not final eligibility:
the server also checks the channel, supervision and individual settings.

When an Owner or Admin selects groups for an unsaved or changed draft, the
builder estimates group impact before saving. The group picker shows member
counts when available; membership alone does not establish eligibility. The
estimate shows eligible devices,
added, updated, removed and unchanged targets, and reasons where eligibility
is unconfirmed. It also names detected setting overlaps; a partial overlap
check means some devices or settings could not be compared. Group previews in
the builder cover Macs. To assign a saved profile to iPhones or iPads, open its
detail page and choose **Assign to a group**. If group impact is unavailable,
check your access and select the group again. This estimate neither saves nor
publishes the draft; the saved preview checks delivery before publication.

When you select groups as well as direct devices, saving a revision can request
direct assignments or withdraw removed declaration assignments before the
group preview is ready. These changes persist if the preview fails or you leave.
Review the group preview and publish it in a separate action. Refresh the preview
if membership changes. Its counts cover the full group preview even when only
part is visible; direct devices can overlap with the group.

Unknown or conflicting group targets block publication. An Owner can provide
an audited reason to publish to included targets; unresolved targets retain
their previous desired state. Apply any pending direct changes and review the
fresh group preview before using this override.

### Manage a standing group assignment

On a saved profile's detail page, choose **Assign to a group** and select a
static group. The group needs a configuration priority; set it on the group,
or in Git if Git manages that priority. Review the eligibility preview before
assigning. The assignment follows group membership and pins the selected
profile revision, even if you later replace the profile.

Open **Configuration > Profiles and declarations** and choose **Profile history and policy
tools** to see standing group assignments. You can also open an assignment
from **Assigned items** on its group page.
Choose **View delivery** to see current and removed members and their latest
delivery states. If the read fails, choose **Try again**. A pending state is
not proof that the device has applied or removed the profile.

To stop one ordinary standing assignment, choose **Unassign** on its row and
confirm the group. Other assignments and the saved profile remain. Devices
stop receiving that assignment, but removal may take time and another
assignment can still apply settings. If the assignment changed, close the
dialog and review it again before retrying. A group publication must be
changed through its publication. For a Git-owned assignment, follow the
[ownership instructions](../../configuration-from-git.md) before removing it.

When a device's profile evaluation is withheld by a layer conflict, delivery
history shows the blocking key and claimants, including group priorities.
Use those details to review the overlapping assignments and the
[selection rule](../../mdm-profile-layering.md#selection-and-conflict-rule).

For a profile in the configuration library, open **Delivery evidence** to review
**Current targets** by state, including pending removals and targets without a
delivery receipt. Use **Load more targets** to read further pages and **View
receipts** for a device's history. Current targets require `fleet.read` and
`operations.read` in the same role assignment. Delivery history shows the latest
receipt for each enrolment, which may be for a different revision and does not
establish its current assignment or installation. A target can also be assigned
an earlier or compiled revision; open the device to inspect its configuration.

A profile is still a profile when delivered through Declarative Device
Management (DDM). The server chooses between the imperative command and a
managed declaration pair from the target, DDM capability and profile host
readiness. The generated pair belongs to the profile route, not to the
operator's native declarations. If a target otherwise qualifies for DDM but
the profile host is unavailable, BrewMDM refuses that route rather than
silently sending the profile by command. For removal, use the
[device observation rules](../../explainers/withdrawal-and-device-observation.md),
not the receipt for the request.

### Review a group publication

On a library item's detail page, select the included and excluded groups and
choose **Review assignment**. Check the named groups, device exceptions,
counts and expiry before choosing **Publish assignment**. Device exceptions
take precedence over group exclusions and inclusions. If membership changes,
cancel and review again. If publication cannot be confirmed, check the
assignment and review a fresh preview before retrying.

You can also open **Devices > Groups** and choose **Assign items to groups**.
In its target preview, each item is counted separately. If publication is
accepted but the latest rollout counts cannot be read, choose **Refresh
reconciliation** to check progress. If publication cannot be confirmed, check
published assignments and preview the latest targets before retrying.

### Roll out a configuration in stages

Open **Configuration > Profiles and declarations > Configuration rollouts**
to assign an unassigned profile
or declaration to a canary group first, then to the remaining eligible Macs.
Both stages must contain eligible devices and have publishable previews with
only new assignments. The same configuration revision is used for both stages.
The rollout cannot take over an existing assignment of that configuration.
It also cannot take over an existing setting or recompose existing privacy
permission settings on a target. Such a conflict blocks delivery to that device.

Viewing rollouts requires fleet-wide `fleet.read` and `operations.read`.
Starting a rollout or approving expansion requires a fresh Owner or Admin
sign-in and those permissions plus `operations.create`. An agent credential
can read rollouts but cannot start or approve them.

1. Choose **Plan a rollout** on the rollouts page or an eligible library row,
   then select the configuration and a canary group. Check the identifiers when
   names are alike.
2. Set **Minimum wait in minutes** from 1 to 10080. The default is 60.
   Set **Maximum canary failure percentage** from 0 to 99. The default is 0.
3. Leave **Expansion approval** at **Wait for approval**, or explicitly choose
   **Authorise scheduled expansion**. Scheduled expansion can reach the
   remaining Macs without another approval.
4. Choose **Preview stages** and review the revision, counts, wait and expansion
   choice. Open **Canary devices** and **Expansion devices** to review the
   captured decisions and exclusion reasons; use **Load more** for further
   decisions. Choose **Start canary** to publish the canary assignment. If the
   previews cannot be published, choose **Edit plan**, resolve the targets and
   preview again. If the previews do not confirm the same revision as the plan,
   refresh the choices and start a new plan.

The control plane halts the rollout if the percentage of failed canary devices
exceeds the chosen threshold. Expansion also waits until the minimum time has
passed, every canary has a terminal result and at least one has applied the
configuration. A waiting device, or stale or missing evidence, does not count
as applied. A profile needs current installation readback; a declaration
needs a current report for the accepted revision. **Expansion started** means
the expansion assignment was published, not that its devices applied it.

Open a rollout and choose **Refresh progress** to see each device as **Waiting**,
**Applied** or **Failed**. For manual progression, an Owner or Admin chooses
**Approve expansion** when the rollout shows **Awaiting approval**. If approval
fails, refresh progress and check that your sign-in is current.

On **Home**, choose **Review halted rollouts** to see which plans stopped.
You can also choose **Halted rollouts** on the rollouts page. A plan can halt because
canary failures exceed the threshold, the approved configuration revision or
device scope changed, or the person who authorised scheduled expansion lost
access. Review the device results, configuration, group membership and
approver's access before planning further work. The canary assignment stays
in place when expansion stops.

### Download a dispatched profile

Open the device's **Configuration** tab and find **Profile delivery history**.
Select **Download .mobileconfig** on the delivery row to get the exact file
sent in that `InstallProfile` command. Admins and Owners can download these
files when BrewMDM can verify the retained bytes. A dispatched file can contain
credentials, and each download is audited.

Download availability depends on the delivery record. Templates whose expanded
bytes were never retained and declarative delivery references show
**Download unavailable**. **Download saved .mobileconfig** in the library
applies to eligible saved revisions under their own download rules.

## Compare two revisions and restore an earlier one

Open the record in **Configuration > Profiles and declarations** and choose the two revisions
in its history. Check which setting names changed. If you need the values, an Owner or Admin
can choose **Compare setting values** after a recent sign-in. This read is audited.
The comparison marks changed secrets without displaying them.

Choose **Review restore** on the earlier revision. Check the impact before selecting
**Restore as new version**. Both revisions stay in history.

- A profile restore creates a new record. Existing devices keep their installed profile and
  existing group publications keep their selected revision.
- A declaration restore updates its assigned devices. Check the names in the review.
  If there are no assignments, the console can save the revision without delivering it.
  If the scope changes during review, reopen the preview.

On a device, open **Configuration** and inspect **Required settings** in the effective
configuration. Check the source configuration and group. Where assignments compete,
read the precedence rule and the other requirements. **Not confirmed** means the evidence
does not establish the applied value.

## Declarations: configured is not active

Author native declarations in **Configuration > Profiles and declarations**. On the same page,
select **Declaration diagnostics** to inspect configured intent. A device can advertise
support for a declaration type without supporting every key in its payload.
BrewMDM checks both the type advertisement and the pinned Apple support rules
for the target and the keys used. Assignment alone does not put an unsupported
revision in a device's manifest. Use the [DDM support matrix](../../mdm-declarative-support.md)
for release and seed eligibility, key restrictions and the evidence behind them.

Diagnostics link an operator-authored declaration to its matching library item
when that record is available. Use the link to view or edit its assignment,
then return to **Declaration diagnostics** with the search and sort retained.
Service-generated records are diagnostics only. If the library cannot be read
or the matching record is unavailable, the assignment link is not shown;
refresh the declarations and check library access before trying again.

For a managed app declaration using `AppStoreID` or `BundleID`, set
`InstallBehavior.License.Assignment` to `Device` or `User` to match the App
Store licence, even when no version is pinned. Set up the licence in Apps and
Books. A version pin is accepted only for a Store source. The server refuses a
save or a new assignment without the required licence type. Existing assigned
declarations remain in place; edit the saved declaration to add the licence
type before assigning it to another device. Use the [declaration report](../troubleshooting/declarations.md#an-older-assigned-declaration-still-delivers)
to find assigned declarations that need repair.

Use the device's declaration view to distinguish current device reports from
configured intent. For configurations governed by an activation, the device
judges the activation and reports its status. Management declarations are the
exception: see the [Apple MDM operator notes](../../operator-guide.md#apple-mdm)
for why an inactive management declaration can still be valid.

## Account updates and profile transitions

Review the editor's account notes before you save a change to CalDAV, CardDAV,
Exchange, Google, LDAP, Mail or Subscribed Calendar. Apple defines which
properties can cause the device to recreate the account. These depend on the
account type and can include server details, the account identity or values
in referenced assets. Mail has different rules on macOS. Recreation discards
local account data and reloads data from the server.

When you move a profile-installed account to a declaration, the device must
find exactly one MDM-installed profile account of that type with matching
properties. With no match or multiple matches, the device does not transfer
control of the existing account. A successful transfer leaves the data in
place and lets the declaration control the account after you remove the
profile. BrewMDM cannot compare the device's profile accounts or confirm a
match before you save. Check the account on an eligible device before
withdrawing the profile. For an example of Apple's matching rules, see the
[Mail account schema](https://github.com/apple/device-management/blob/4247d8083a5d86f9e10df303ba5f60d7e5f48f3c/declarative/declarations/configurations/account.mail.yaml).

## Template variables

You can put template placeholders in string values across configuration
profiles (including macOS custom preference payloads), native DDM declarations
(configurations, assets, management and activations) and imperative managed app
configurations (`Settings` `ApplicationConfiguration`, `InstallApplication` and
`InstallEnterpriseApplication`).

| Variable | Value on the assigned device |
| --- | --- |
| `{{serial_number}}`, `{{hardware_udid}}` | Serial number and hardware UDID from MDM enrolment. |
| `{{device_name}}` | Device name from an acknowledged Device Information response. |
| `{{user_name}}`, `{{user_email}}` | Linked directory user's display name (or directory account name) and verified contact email. |
| `{{department}}`, `{{location}}`, `{{asset_tag}}` | Device details entered by an operator. |
| `{{custom_attribute:definition-id}}` | Current value for that attribute definition (agent report, current script report or admin-set value). Replace `definition-id` with the attribute's UUID. |

Directory users, device details and endpoint custom attributes require a
verified link between the MDM device channel and the managed endpoint, not an
inferred correlation. Admin-set custom attributes stored directly on an
agentless enrolment resolve without an agent correlation. A typed custodian
label or a directory username that looks like an email is not an email source.

BrewMDM keeps the stored template unchanged and expands placeholders only when
the target device fetches the item. Expanded values are escaped for the target
format (XML in profiles and managed app configuration plists, JSON in
declarations) and are not written to logs, audit rows, evidence or readbacks.
Profiles that contain placeholders are routed through the imperative
`InstallProfile` command even on DDM-capable targets, and the static profile
host refuses any templated profile. Hosted `com.apple.asset.data` files that
contain placeholders in text, JSON, XML or plist media types are refused at
both declaration fetch and asset download rather than serving literal
placeholders.

If any placeholder cannot be resolved (a missing value, an unknown or unclosed
variable, or a value that itself contains `{{`), delivery is refused for that
target and literal placeholder text is never sent:

- Declaration fetches refuse with `declaration-variable-unresolved`.
- Queued profile commands park with `profile-variable-unresolved`.
- Queued managed app configuration commands park with
  `app-config-variable-unresolved`.

[Service certificates](../../mdm-service-certificates.md#user-channel) use their
own closed template set on the device and macOS user channels, where
`{{user_email}}` resolves for both SCEP and ACME once a directory user is
linked to the device. A variable value change alone does not prompt devices to
re-fetch a declaration revision or profile they already hold.

## OS updates: settings, deadlines and currency are separate

- **Software update settings** govern behaviour such as deferrals and
  notifications. An enrolment cannot receive two different settings
  declarations, but settings can coexist with enforcement.
- **Specific enforcement** names an OS version, optionally a build, and a
  deadline in the device's local time. Two declarations cannot enforce the
  same target on the same enrolment. A build change does not let a replacement
  move a deadline later for the same OS version. A cohort change that needs an
  extension must go through the explicit, audited acknowledgement for that
  change.
- **OS currency** assesses a reported version against a catalogue floor for
  the device's hardware. It also covers iPhone and iPad, and can be unknown
  when evidence is missing. It neither publishes a target nor installs one.

**Security > OS updates** resolves each cohort's intent against ordinary
releases in Apple's public or managed catalogue, using the members' hardware
to determine what they can install. The delay sets the enforcement deadline,
not when the update is offered. Missing catalogue or hardware evidence does
not justify guessing a new target. Enter a device-local deadline time for each
intent; the form applies no default time.

Macs retain their laptop and server cohorts and the **Group assignments** publication
step. Choose **Review** on a cohort to inspect its target and any hold. In a Mac cohort, **Devices without a target** links each addressable device
to its enrolment record. A device remains listed if its name cannot be loaded.
For iPhone and iPad, review and publish the stored hardware group from
**OS updates**. These devices need supervised device enrolment, iOS or iPadOS
17 or later, and declarative management with reported support. User Enrolment
and unsupervised devices are not eligible for this workflow.

A saved resolution does not reach a device until publication. Neither
publication nor a pending declaration proves installation. Use the device's
reported OS and installation status to see what happened.

## Beta programme scope

A beta policy controls participation in AppleSeed for IT. Requiring a
programme on an enrolled device leaves the choice of OS build separate.
BrewMDM stores the programme token for you. Keep it out of ordinary declarations.
See [Apple beta support](../../apple-beta-support.md) for the supported schemas.

1. As an Owner, open **Devices > Add devices > Automated** and choose
   **Sync ADE devices**. After a successful sync BrewMDM checks which
   programmes Apple offers your organisation. A failed lookup keeps the
   last list. An empty list or disabled access retires the programmes.
2. On an active organisation-owned enrolment, open **Configuration > Apple
   beta policy**. Check **Programme status**. The device needs declarative
   management and support for the selected setting.
3. Choose a **Beta policy**. **Offer** lets the person decide. **Require**
   enrols the device in the programme. **Disallow** turns off participation.
   A Mac needs supervision. An unsupervised, device-enrolled iPhone or iPad
   can receive an offer only.
4. For **Offer** or **Require**, select the **Beta programme**. Choose
   **Save choice**. To remove the policy, select **Withdraw**, then
   **Withdraw choice**.

Check `softwareupdate.beta-enrollment` for participation. Check the OS
version and build separately to see what the device installed.

### Require a build during Mac setup

Before an assigned Mac enrols, open **Overview** on its automated enrolment
record. Under **Apple beta policy**, select **Require**, choose the programme
and enter both **Minimum macOS version** and **Minimum build**. Choose
**Save choice**. Setup Assistant requests that build during enrolment.
Save the choice again after enrolment to deliver the programme policy.

Enforce-latest does not select a beta build from programme participation.
