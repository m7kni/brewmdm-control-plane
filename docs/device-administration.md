---
kind: guide
reader: operator
---

# Device administration in the console

This page covers saved views, device records, groups, scripts, patching, endpoint secrets and security
benchmarks.

## Console display

Open your account menu and choose **Compact** or **Comfortable** under **Display density**.
Compact is the default. The choice is saved for your account in this browser and follows you
across its tabs. If the browser cannot save it, the console says the choice applies only for
the session. Table row spacing changes on wider screens with a fine pointer.

The console groups related pages under tasks. See [Find a task in the console](guide/getting-started/index.md#find-a-task-in-the-console)
for how to open them.

Formatted timestamps in tables show relative times. Outside tables, they use your
browser's local time. Hover over one to see its UTC time.

## Saved device views

On **Devices > All devices**, use **Full list** or **Triage** and use **Saved views** to keep the current view, filters, sort and columns under a name. The console keeps your views and column choices on the server, so they follow your sign-in to another browser. A link or saved view with its own columns still opens with those columns instead of your defaults.

**Triage** prioritises devices for follow-up. It includes inactive MDM enrolments and excludes pending automated enrolments. **Needs attention** includes devices whose status is other than **Checking in** or whose reported compliance is non-compliant. Search and triage filters apply to loaded devices; load more to extend the results. The loaded and matching counts do not necessarily cover the whole fleet. A saved view does not save how many pages you loaded.

Use **Next page** and **Previous page** to move through loaded devices. Loading another
display page does not fetch more devices. Selections and matching exports can include
authorised matches on other loaded pages.

On a phone, use **Show details** on a device card to reveal its other selected columns.
The sort controls above the cards select the field and direction.

Use **Columns** to choose the fields in the list and its CSV export. Device names remain visible
as record links even when **Name in CSV** is not selected. Under **Export**, **Download visible CSV** includes the
rows on the current page and selected columns, so it omits names when **Name in CSV** is off. When **Last
seen** is shown, open **How to read check-ins**, when available, to explain the agent activity strip.

Views start private. Owners and Admins can share a view with all Owners and Admins, who can open it but cannot edit it. Sharing includes the view's search text, not the devices it matches. Opening a view uses the reader's existing fleet permissions.

If this browser has older local preferences, the menu offers **Upload browser preferences** once for this user. Upload adds views as private and keeps server views with the same name and any server column choices. Choose **Don't upload** to dismiss the offer for this browser. If an upload fails, the local copy remains and the console offers it again.

## Device details

An active Mac with a unique verified link between its BrewMDM agent and Apple MDM enrolment opens a shared device record. You need access to both records. The record identifies the two connections separately and keeps the device ID and enrolment ID under **More device facts**. If the link cannot be confirmed, the record shows only the channel you opened. Review [suggested device links](guide/fleet-assurance/index.md#confirm-a-suggested-mac-link) when a link needs attention.

The shared overview combines checks and activity from the two connections. If their
reported OS versions differ, compare the report times before acting. When you open a
device from group members, **Back to group members** returns to that list and its search.

For a browser session, the [enrolment eligibility read](api/reference/mdm-enrolments.md) includes `verifiedAgentDeviceId` only when the active Mac's agent link is unique, verified and independently readable by that session. An absent field does not prevent reading the enrolment.

On a linked Mac, available MDM actions include Lock, Erase and Retire. The console checks the link and action eligibility again before sending. If it cannot confirm the target, refresh the device and review the enrolment before trying again. Retiring the MDM enrolment does not retire the BrewMDM agent.

On a device record, **Edit name** changes the logical name shown in the console. Where **Review device rename** is available, it also lets you review and queue an MDM rename for the selected enrolment. Use later device inventory to confirm the reported name.

Operators record a custodian, asset tag, department, location and notes for each device, and optional purchasing
details: purchase date, supplier, order number, warranty end, lease end and purchase price. Dates are calendar
dates (`YYYY-MM-DD`). The price is an exact decimal amount with no currency symbol. The device record
edits them one device at a time. Under **All devices > More actions**, choose **Import or export device metadata CSV** to export and import them as CSV.

- The export lists every active device. Its columns are `serialNumber`, `deviceName`, `custodian`,
  `assetTag`, `department`, `location`, `notes`, `purchaseDate`, `supplier`, `orderNumber`, `warrantyEnd`,
  `leaseEnd` and `price`. Exporting needs `fleet.metadata.read`, importing
  `fleet.metadata.manage`. An [agent credential](agent-credentials.md) with the required authority can export, preview and apply an import.
- An import matches each row to exactly one active device by serial number, as the agent or a verified MDM
  correlation reports it. A serial an agent reports for itself that an MDM enrolment also reports, with no
  verified correlation between them, is a conflict row (`uncorrelated_enrolment`), and the export leaves that
  device's serial cell empty. `deviceName` is ignored. Leave out any column you do not want to set.
- An empty cell leaves the field alone. `(clear)` removes the value. The export quotes every cell and puts an
  apostrophe before one that starts with `=`, `+`, `-`, `@` (also in full width, or behind spaces), a tab, a line
  break or `;`, or that reads
  `(clear)`; an import takes that apostrophe off, so a stored value of `(clear)` comes back as text. Notes cannot be cleared by import; a
  new note is added and becomes the latest, and the earlier ones stay until they are redacted.
- The preview lists every row: what it would change, or why it is not matched, in conflict or invalid. Applying
  changes only the rows shown as changes, in one transaction. If a device changed after the preview, nothing is
  applied and the file has to be previewed again.
- Each changed device gets a `device.details.changed` audit event that names the fields, never their values.
- One import takes at most the rows and the bytes in `api/admin-api-limits.v1.json` (`deviceDetailImportRows`, and
  `responseBytes` for its request and its preview). The console exports as many files as that needs, and each one
  imports whole as it was exported; edits that make a file larger can need it split again. Import each file on its own.
- `GET /api/v1/device-details/export` returns the whole export as one file, or a conflict (409) when no one import
  takes it. With `?part=first` it returns the first of several files and names the next in the
  `X-BrewMDM-Device-Details-Next-Part` header: send that value as `part` until a response has no such header. The
  files follow the device id and each is read when it is requested, so a device enrolled after the first file can
  be missing. A part is refused (409) only when one device alone is more than an import takes.
- Device group rules can use `custodian`, `asset_tag`, `department`, `location` and `notes` (the latest note).
  A device with no value never matches, whether the rule is an equality or its negation.
- What Apple Business reports shows beside the details on the device record. Neither overwrites the other.
- A device enrolled in MDM without the agent has no device record yet, so its row is reported as not matched.

### Tags

A device holds free-form tags, such as `loan pool` or `kiosk`. The device record lists them and an operator with
`fleet.metadata.manage` adds or removes them there. A tag is one line of text, compared without regard to case, and a
device keeps the spelling it was first given. `POST /api/v1/device-tags` adds and removes tags on one device or on many
at once: every device in the request changes, or none does. Adding a tag a device holds, or removing one it lacks, changes
nothing, so the request takes no `Idempotency-Key`. A details edit or CSV import never changes tags. A group rule reads
them with the `operator.tags` fact: **contains** matches one whole tag, and a device with no tags is known to lack it.
Changing tags is audited as a `device.details.changed` event that names the field `tags` and never its values.

### Assigned users

A device record's **Attributes** tab shows the directory user the device is assigned to, where the assignment came
from and the earlier assignments. Each user links to their own page. **Devices > People** lists directory
users who hold or have held a device. Open a person’s page to see their current and earlier devices.

- A user is the directory's provider and stable ID. Renaming them in the directory keeps their devices, and two users
  with the same name stay separate; the account name beside each tells them apart.
- Reading either needs `fleet.metadata.read`. A user who has never had a device is not listed. A name an owner typed
  for a console account is not shown: only the directory's own name is.
- A user the directory has deactivated stays listed as inactive, with the devices still assigned to them.
- `POST /api/v1/directory-users/search` finds users by part of a name, or by a whole directory ID. The name goes in the
  body, so it is in no URL. `GET /api/v1/directory-users/{directoryUserId}` reads one user and their devices.

## Who can send a device command

Before sending a one-off MDM command, even on a repeat, BrewMDM checks that the requester still has an active
account, the required permission and access to the device. If an agent credential made the request,
it must still be active and have the required scopes. These checks follow the account if you link
it to a different sign-in provider. An agent operation, read-only command or tap keeps its current
lease and needs a fresh check for the next attempt.

Upgrade every server node before relying on these checks. An older node can still queue or send
commands without them. BrewMDM still sends commands queued before the upgrade without a recorded
requester. Where a request already records an agent credential, its access checks still apply.

One-off work includes removing an unassigned profile, sending a certificate directly and running
scripts before or after a package install or on removal.

When access ends, the server closes the request and records the reason in the audit log.
Restoring access leaves it closed. This also applies to turning off Lost Mode, unlocking a user
account and removing an app after a direct unassignment. Another person with the required access
can submit a fresh request. **Operations** shows recent tap closures and the affected devices.

If BrewMDM sent an MDM command before closing it because access ended, it records late replies
and acts on the first final reply. The command stays closed. Closing a Return to Service erase
also frees the device for a new request.

A Mac may already have changed its FileVault key, Recovery Lock password or local administrator
password. BrewMDM shows the change as uncertain and holds off another change until the Mac
answers or the command expires. Expiry leaves the outcome unconfirmed. BrewMDM stores a valid
returned FileVault key for confirmation. A password reveal and its audit entry show when the
password is uncertain. For Recovery Lock, an unanswered change that may have reached the Mac
can also make the held password uncertain. Verification can confirm an earlier password; only
changes requested after that confirmation can make it uncertain again.

A profile saved for one enrolment is standing configuration, just like a profile assigned to a group.
This covers uploads and the privacy, FileVault and system extension editors. BrewMDM checks your
permission and device scope when you save, withdraw or retry the profile. The audit log names the
person who made the change. The server carries out the assignment or withdrawal even if that person
later loses access. A retry leaves the assignment in charge of delivery. App assignments also continue
after the publisher leaves.

A source test checks which code can queue work on behalf of the server or an assignment.
It runs during development. The server checks personal access at delivery.

## Managed scripts

**Configuration > Scripts and checks** holds scripts that run on Macs, as root or as the signed-in user. Each saved change is a new
revision, and a revision never changes. The server signs each Mac's scripts for that Mac alone. They are not part of its policy.

A Mac needs an agent with a script runner. Until its agent reports one, the Mac gets no scripts, and the script page and
the Mac's **Activity** tab say **Update the agent to run scripts**.

The **Activity** tab gives one reason when a Mac's scripts are on hold. Three of them are about the
[policy signing key](backup-and-restore.md#policy-signing-key):

- **The Mac still trusts the old server key.** The key has changed, and the server has stopped using the old one or the
  Mac refuses work because of the change.
- **The Mac trusts a key that this server does not have.** This follows a rebuilt server, or a profile or pin file from
  another server.
- **The Mac trusts a key that this server lost.** An Owner replaced the key because the server could not open it. The
  hold also ends if the right wrapping key opens the old key again.

A Mac that this server manages gets the current key by itself. On any other Mac, replace the trust profile or pin file,
or run `brewmdm-script-runner reset-trust` as root. Changing the key alone stops no scripts: the server goes on signing
with the key each Mac holds, and **Stop using this key** is refused while an enrolled Mac still holds that key.

| Task | Owner | Admin | Operator | Auditor |
| --- | --- | --- | --- | --- |
| Write, revise and archive a script (`scripts.manage`) | yes | yes | no | no |
| Approve a revision and assign it to device groups (`scripts.manage`) | yes | yes | no | no |
| Open scripts, see runs and run an approved revision (`scripts.run`) | yes | yes | yes | no |

An Owner or Admin's agent credential can do it within its issuer's authority. Custom roles can hold either capability; see [custom roles](guide/identity/console-access.md#give-people-a-role-at-the-right-source) for prerequisites and scope.

- To approve a revision, open the script, choose **Review assignments**, add a group and choose **Approve revision**. Set
  the frequency to **On demand** to approve the script without scheduling it.
- For each target Mac, **Run now** needs one role assignment that covers it and grants both `fleet.read` and `scripts.run`.
- An Operator can run an approved revision on any active Mac they can reach, not only on Macs in the assigned groups.
- When a revision has no live approval, **Run now** needs one fleet-wide role assignment granting `fleet.read`, `scripts.run`
  and `scripts.manage`. This approves the revision for that request alone; it stays closed to Operators.
- A new revision clears the assignments and ends waiting runs, so it needs its own approval. Only the latest revision of
  a script that is not archived can run.
- If an older revision names the service account, publish a new revision and choose who it runs as before approving it.
- A signed package can run a script before and after it installs, and one to uninstall it. The package item has its own
  approval of the exact revision, apart from any group assignment. It does not allow manual runs. See
  [software delivery](guide/software-delivery/index.md).
- If you clear every approval, BrewMDM withdraws the waiting runs that Operators queued, and those of anyone whose role
  has changed since they asked. A Mac that already has a request may still run it.
- A **Run now** lasts only while whoever asked for it could still ask. BrewMDM checks each time the Mac fetches its work: the
  person's role and account, the device groups their role covers, or the agent credential and its issuer.
  If the right has gone at that moment, the run ends and does not come back with the right. A right that
  is lost and restored between two fetches leaves the run in place. If several people asked for the same run,
  it lasts while one of them could still ask. A Mac that already started it still reports the result. The run list
  shows a run that ended before it started, with the reason. Group-assigned scripts, their retries and package scripts do not depend on a person.
- If you can run scripts only on some groups, open **Configuration > Scripts and checks** to see approved revisions. You can run them
  on eligible Macs in your groups even when another group holds the only approval. You see counts and results for your
  groups, not drafts, script bodies or other groups' assignments. Only the latest revision is visible, and only while it
  is approved. A direct link to an unapproved or archived script shows a not-found page. Recurring group assignments and their retries stay
  with the assigned groups.

### Create a script

1. With fleet-wide `scripts.manage`, open **Configuration > Scripts and checks** and choose **Upload script**.
2. Enter a name. Use **Upload script file (optional)** or enter the **Script body**.
3. Check **Interpreter**, **Run as** and **Time-out (seconds)**. A new script
   starts with zsh, **Root** and 300 seconds. Choose **Signed-in user** for a
   change that needs only that person's access.
4. Choose **Create script**. Check revision 1 before you approve it. For a later
   change, choose **New revision** and review who it runs as and which live group
   assignments will end before choosing **Publish revision**. The previous approval
   does not carry over.

Under **Immutable revisions**, use **Compare with** the preceding revision to
review changed settings and script lines. After publishing, **Load previous
assignments** fills the assignment editor with the groups and schedules that
publication ended, while no assignments are active. The option disappears after
you save or clear assignments, or archive the script. Review them and choose **Approve
revision** to save and approve them for the new revision; loading them alone
changes nothing.

### Queue a script and check the result

1. In **Configuration > Scripts and checks**, open the script. Check its latest revision and **Run as**.
2. Choose **Run now**, select the active Macs under **Target Macs** and confirm the count.
   You can also select devices in **Devices > All devices** and choose **Run script now**.
   Check which devices the confirmation leaves out.
3. On the script page, **Run now receipts** lists each accepted request with its Mac,
   revision and expiry. Repeating a request can keep the original expiry.
4. Refresh the runs on the script page or open the Mac's **Activity** tab. A result
   appears when the Mac reports back. Check **Ran as** and **Exit status** before
   you decide whether to retry.

For a failed run, choose **Run again** on its row to request a run on the same
Mac. Review the confirmation. It queues the current revision, which can differ
from the revision that failed; the dialog identifies a change in revision.
The current approval and permission rules still apply.

If you have a receipt but no result, check **Withdrawn Run now requests** for
the reason the request ended. This includes scheduled requests that expired.
A Mac that already had the script can still report a result after expiry.
If the request is still pending, check **Script readiness** on the Mac's record.
A request can wait for an agent update or for someone to sign in. A receipt alone
cannot tell you whether running the script again would repeat a change.

### Schedule a one-off script run

In the **Run now** dialog, choose **Schedule for later**, enter a future **Start time (viewer local time)**
and confirm the target Macs. The same approval and target permissions as **Run now** apply. Each
scheduled request is separate from other requests for the script. The Mac cannot receive it before
the start time, and it expires 24 hours after that time. Approval and the requester's current rights
are checked again before delivery.

On the script page, **Pending scheduled runs** lists requests waiting for their start time or handoff.
Choose **Cancel** on a row to cancel it before handoff. Cancellation is refused once the Mac has
received the run, or the request has completed or expired. A cancelled request cannot be resumed;
schedule another if needed. Cancellation records `operation.schedule.cancelled` and
`operation.target.terminal` audit events for the request.

### Who a script runs as

**Run as** is part of the revision, so changing it saves a new revision, ends the approval and needs `scripts.manage`.

| Run as | What it can do |
| --- | --- |
| Root (the default) | It can change anything on the Mac, and runs whether or not someone is signed in. |
| Signed-in user | It can change only what that person can, in their own session. Use it for a person's own settings and files. |

A script for the signed-in user has two limits:

- **It waits until someone is signed in.** That is the person whose session is on the screen, even when the screen is locked.
  Someone who is signed in behind another user does not count. The script's page and the Mac's **Activity** tab then list it
  under **Waiting for someone to sign in**. That is not a failure. A **Run now** waits up to 24 hours, then shows as
  **Not started**. An assignment keeps waiting.
- **Its result is not proof.** The person cannot change the script, but they can stop it or alter its output. Do not
  use its result, or a custom attribute that it sets, to decide what a Mac may have. Use a root script for that.

### What a Python script needs

A Python script runs with the Python in Apple's Command Line Tools, at `/Library/Developer/CommandLineTools`. Homebrew's
Python is never used, because the Homebrew service account can change it. The Python inside Xcode is not used either.
macOS does not come with the tools, and a run never installs them. Without them the run ends as **Interpreter unavailable**.

To see whether a Mac has the tools, open the Mac, then its **Inventory** tab, and read **Command Line Tools**.

BrewMDM does not install the tools. **Software > Catalogue > Signed packages** holds installers that put an app on a Mac, and the
tools are not an app. Install them in one of these ways:

- On the Mac, run `xcode-select --install` in Terminal and follow the prompts.
- Download the Command Line Tools package for that version of macOS from Apple's developer website and install it.

If you cannot install the tools on every Mac, write the script for bash.

### What a root script can hand over

Root can change anything on a Mac, so read a script before you approve it. The console warns in two cases:

- **The script names `/opt/homebrew`.** The Homebrew service account owns that folder and can change the files in it. If
  a root script runs a program from there, that account can become root on the Mac. Use programs that macOS supplies.
- **The group's rule reads facts that a Mac reports about itself**, such as installed packages, open vulnerabilities or
  custom attributes. That service account can change those reports, and so put its Mac in the group. The signed-in user
  can do the same through an attribute whose script runs as them. Either can only bring in the script that you approved,
  but the script then runs where the Mac says it should.

BrewMDM starts a root script safely: with an interpreter that only root can change, a short `PATH` and an environment that
nobody on the Mac can add to. It does not control what the script does next. That part is the author's duty:

- **Do not run, source or load anything that another account can change.** That covers `/opt/homebrew`, `/usr/local` and every
  home folder: programs, shell files, plug-ins, and Python, Perl or Ruby modules. The account that can change the file can
  become root on the Mac. The console warns about `/opt/homebrew` only, so check for the others yourself.
- **Do not add those folders to a search path**, such as `PATH`, `FPATH` or `PYTHONPATH`.

### Give a script values

Parameters reach the script as environment variables. Put double quotes around each one, as in `"$PARAM_NAME"`, or the
shell splits its value into words. A value is only text: a device name that looks like a command runs nothing, unless the
script itself runs it, for example with `eval`.

Under **Value from**, type a value or choose one that BrewMDM fills in for each Mac:

| Value from | What the Mac gets |
| --- | --- |
| Typed here | The same value on every Mac. |
| Device name | The name that the Mac last reported through MDM, or else the name it enrolled with. |
| Serial number | The Mac's serial number. It is empty if BrewMDM does not know it, or if linked records disagree. |
| Assigned user's email address | The verified address of the directory user who is assigned to the Mac. It is empty if nobody is assigned, or if that person has never signed in to BrewMDM. |

- **A script still runs when a value is empty**, so test for it: `[ -n "$PARAM_EMAIL" ] || exit 1`. A value is also empty if it
  is longer than 1,024 bytes or has a line break or another control character. BrewMDM never shortens one.
- **A changed value reaches the Mac when it next asks for work.** A script that runs once and has already run does not run again.
- **The choice is part of the revision**, so you approve it with the script. Scripts for software packages can use it too.
  Custom attribute scripts have no parameters.
- **An email address is personal data.** BrewMDM sends it only to that Mac and shows only the choice in the script's history.
  Everyone who can open the script can read what it prints, so do not print the address. A script that runs as the
  signed-in user gives the address to whoever is signed in.

### What a run reports

The run history says who each script ran as and how it ended. Runs from before scripts ran as root say **Not recorded**.
Runs for a package say **Package**.

| Exit status | Meaning |
| --- | --- |
| Exited | The script ended with this exit code. Anything but 0 is a failure. |
| Timed out | The Mac stopped the script at its time-out. |
| Interrupted | The Mac stopped during the script. It may have finished. It counts as a failure, so an assignment that allows retries runs it again. |
| Interpreter unavailable | The script did not run, because the Mac has no copy of the interpreter that only root can change. For Python, [install the Command Line Tools](#what-a-python-script-needs). For zsh, the Mac has its own `/etc/zshenv`: use bash. |
| Could not start | The Mac could not start the script. |
| Not started | The Mac reports that it did not start the run. A one-off request can remain pending until its own expiry and can be offered again. For a script that runs as the signed-in user, this is not a failure. |

### Custom attribute scripts

A script on a custom attribute has the same choice of who it runs as, with root as the default. As the signed-in user it
waits until someone is signed in, and until then the attribute keeps the value it has. That person can also change the
value it reports, and so which groups the Mac joins when a group rule reads the attribute.

Publishing a script sends it to every Mac that can run scripts, so adding or changing one, or choosing who it runs as,
needs `scripts.manage` as well as `custom-attributes.manage`. A script from before this change shows **Choose who this
script runs as** and does not run until you choose and publish it. The values it reported before stay on the page as
stale, and so does a value from an older run that a Mac reports late. A group rule reads a stale value as unknown, so
Macs can leave a group that depends on one until the script runs again.

Everyone who can open a script can read its body, its parameters and the captured output of its runs. Never put a password,
key or token in a script.

New revisions, assignment changes, archiving and run requests are written to the audit log with the person, or with the
agent credential and its issuer.

## Third-Party-Patcher profile

Use **Software > Updates > Third-Party-Patcher** to roll out App Auto-Patch.
It updates selected apps already on a Mac. To install an app for the first time,
see [software delivery](guide/software-delivery/index.md). **Previous provider**
only keeps profile revisions. Publishing there sends nothing to Macs.

You can update Audacity 3 (`audacity3`), Firefox (`firefoxpkg`), Google Chrome
(`googlechromepkg`), Microsoft Edge (`microsoftedge`) and Nextcloud (`nextcloud`).
Select one or more together. Each catalogue entry needs the matching label,
bundle and publisher. Preview other titles separately for planning.

New assignments use one shared definitions package. A Mac receives it only
after its paired BrewMDM agent reports that it can read the shared files. The
declaration must be from the current pairing and no more than an hour old. If it
expires or the agent withdraws support, delivery stops and BrewMDM begins
withdrawal. An existing Audacity assignment keeps its original package until
you review and assign it again.

### Roll out App Auto-Patch

1. Check **App Auto-Patch assignments**. Rollout starts off. If it is already on,
   confirming an assignment starts delivery to eligible Macs.
2. Approve the [definitions package](#app-auto-patch-definitions-package) and
   the reviewed App Auto-Patch installer before assigning Macs. In **Software > Catalogue > Signed packages**, use the **App Auto-Patch** delivery route for the title
   to update. Changing the route alone assigns nothing.
3. Under **Preview**, choose a **Proposed device group**, add the catalogue titles
   and review the settings. With no title selected the patcher updates nothing.
   Choose **Generate preview**. Check the Macs and the permissions the profile grants.
4. Under **Assignment target**, choose the entire group or one Mac. A group includes
   future members. A direct assignment stays with that enrolment even if it leaves
   the group. **Exclude target** overrides any inclusion. Different content assigned
   to the same Mac creates a conflict.
5. Keep **Fixed to reviewed content** or choose **Follow published preferences** for
   compatible preference changes. Choose **Approve and assign**, check the target
   and confirm with **Assign**.
6. Check existing assignments before opening **App Auto-Patch rollout setting** and
   enabling **Allow App Auto-Patch rollout**. It releases all eligible assignments.
   Turning it off starts withdrawal across the fleet. It leaves the app installed.

Use **Refresh assignments** to check progress. The Mac first confirms preferences
that ignore every title and the definition files. Only then can the installer follow.

### App Auto-Patch definitions package

App Auto-Patch is not sent to a Mac until the reviewed definition files are in place, and those files arrive in a
package you sign. The page lists each file with its full path, size and SHA-256, and the pinned source to take it from.
Include all five label files even if you select just one title. Leave out `LabelVersionHelper.zsh`.
App Auto-Patch supplies that helper itself.

1. Copy the files unchanged into an empty folder that mirrors their full paths. Make directories mode 755 and
   `Installomator.sh` executable. Nothing may be writable by a group or by everyone.
2. Build the package with `pkgbuild --root <folder> --install-location / --ownership recommended --identifier <id>
   --version <version> definitions-component.pkg`. Keep the default compression.
3. Sign it as a product archive with `productbuild --package definitions-component.pkg --sign <Developer ID Installer>
   definitions.pkg`. The signing team must be an approved publisher.
4. Upload it under **Definitions package**, check the listed publisher and digest, then choose **Approve package**. Uploading and
   approving need fleet-wide `software.manage`.

A package with an install script, an app, a link, another file or different bytes is refused and nothing is stored.
The check does not read JavaScript in a Distribution file, so approve only a package that you built as above. Approving
sends nothing by itself. An assignment uses the newest package approved before it was recorded, so record earlier
assignments again. Use the same installer identifier for later versions.

The preferences profile also approves App Auto-Patch on the Mac, so nobody has to answer a macOS prompt. BrewMDM sends no
separate approval profiles, so look for these in the App Auto-Patch preferences profile on the Mac:

- Its root helper and login item run in the background, and the user cannot turn them off. This covers only items with App
  Auto-Patch's names that its publisher signed.
- Its root helper, signed by the same publisher, has the App Management permission, which it needs to replace other apps.
- It can show notifications.

The approvals reach the Mac before App Auto-Patch and are removed with the preferences, once App Auto-Patch is gone. The
preview lists them. The first two need a Mac with user-approved MDM, which automated enrolment gives. Another Mac refuses the
whole profile, and App Auto-Patch is not sent to it.

The same profile locks App Auto-Patch's own settings. Users cannot change them, and App Auto-Patch and its root helper ignore
anything a user saved there before. Without the lock, a user could add a title of their own, and App Auto-Patch would install
and update it although BrewMDM's preferences ignore every title. Users can still put an update off when App Auto-Patch asks.

If you already send your own approval profiles, compare them before you remove them. Profiles copied from App Auto-Patch's
samples also do two things that BrewMDM's approvals do not:

- They give the app Full Disk Access. App Auto-Patch needs it to see Focus or Do Not Disturb, and so to hold a prompt back.
- They lock on two more LaunchAgents. `xyz.techitout.appAutoPatch.agent` matters only if you deploy that agent yourself.
  `xyz.techitout.appAutoPatch.firstlogin` came with App Auto-Patch 4.1.1, and BrewMDM sends 4.1.0.

If you rely on either, send a profile with only that part. A background item rule that names only a label approves an item
from any signer, so add the publisher's team identifier to it.

An assignment for a reviewed title that was recorded before the approvals or the lock were included needs a new review. An
assignment without one sends nothing to a Mac.

### Choose update settings

**Ignore apps on external drives** starts off. Turn it on to limit discovery to the boot volume.

**Update closed apps when nobody is signed in** starts off. By default, App Auto-Patch must be running to check for
updates in the background. Turn this on to let its [helper](https://appautopatch.app/reference/preferences/#backgroundpatchclosedappsscheduler)
run those checks even at the login window. BrewMDM enables them only when the reviewed titles are active. The helper
updates installed apps that are closed. It keeps the usual four-hour interval, so an update can take time to start.

Leave the following settings empty to keep App Auto-Patch's defaults.

- **Longest deferral** is the longest time a user can put an update off at once. The menu also offers 60, 120 and 240
  minutes where they are shorter. The default menu goes up to 240 minutes.
- **Install deadline** is the number of days into a patch cycle after which updates install, whatever the user chose. App
  Auto-Patch then closes an open app, and unsaved work can be lost. The default is no deadline. App Auto-Patch starts a new
  cycle each day by default, which leaves no room for a deadline in days, so setting one makes the cycle weekly. Once a
  Mac has finished a cycle, newer updates wait for the next one.
- **Notifications** covers the notices about available updates and finished background updates. The prompt to defer and
  the reminders before a deadline still appear.

A changed setting is a new review: preview again, then record the assignment again. Settings need a selected title and
approved packages, so approve the definitions package and the App Auto-Patch installer first. The catalogue compares App
Auto-Patch by its build. An entry added earlier that compares the short version is never sent. Retire it and upload the
package again.

Once the Mac runs the reviewed App Auto-Patch and has confirmed the files within the last hour, BrewMDM replaces the
preferences with ones that let the assigned titles be updated. App Auto-Patch updates each only where the app is installed
and out of date, and never installs it. Every assigned title needs an approved, active version in the catalogue before any
can start. When you make another version active, the Mac ignores every title for a short time, then the titles start for the
active versions. An assignment recorded before titles could be updated needs a new review.

### Check rollout and progress

The assignment and effective scope tables show Mac names where available.
Content digests are shortened in the table and can be copied in full.

To see one Mac, open its device record and select **Software**. **App Auto-Patch** shows whether the Mac is assigned, the
installed release, the titles it manages, whether it is being withdrawn, and when the Mac last reported. What the Mac has
not reported is shown as not known.

In **Activity > Reports**, select **Mac app patch report**. Choose an assigned count to see
the Macs for that title. App Auto-Patch 4.1.0 reports updates waiting or put off,
install attempts and failures. An older BrewMDM agent only reports a waiting update.
A download timeout can appear as an install failure in 4.1.0. If the Mac cannot
check a title or its report is over an hour old, progress is unknown. Withdrawal
stops these reports.

When an app moves to another publisher, the installed copy is signed by another team than the reviewed definition expects.
App Auto-Patch then leaves the app out and reports nothing. The BrewMDM agent reads which team signed the installed app, so
the report and the Mac's device record show **Publisher changed** with both team identifiers. Such an app never counts as
current, whatever its version. To replace it, withdraw the App Auto-Patch assignment or exclude the Mac from it, then assign
the app's package from the catalogue. An app has one update owner on a Mac, so end the first before you start the second. An
agent that does not send the team, an unsigned app or a reading more than an hour old leaves the progress unknown.

Use the separate app inventory to confirm the version. Check that the Mac took that
inventory after the title started. A stale reading cannot confirm an install.

When the last install a Mac answered failed, its rollout says **Failed** with the reason, the Mac's error and the time it
answered. The report shows the same on that Mac's title, including a Mac where App Auto-Patch has not started the title yet
(claim `not-started`). The failure goes away when a later attempt succeeds.

A server upgrade can change what a review covers, such as the reviewed release or the replacement notice. The assignment
list then shows **New review required**, and each Mac says so too. BrewMDM sends those Macs nothing new. What a Mac already
has stays: App Auto-Patch, its preferences and a title that has started, which App Auto-Patch goes on updating. An
upgrade never takes them away by itself. To go on, preview again and record the assignment anew. To stop, withdraw it.
If the Mac's definition files or App Auto-Patch itself change, or another route takes the title, the Mac still goes back
to ignoring every title.
If the assignment that sent the definition files stops covering a Mac and another one with the same review still covers it,
the Mac ignores every title for a short time. BrewMDM sends the files again under the other assignment, then starts the title.

If you record the new assignment before its definitions package and the App Auto-Patch installer are approved, it cannot
send anything yet. A Mac that BrewMDM already manages is then held, not withdrawn: it goes back to ignoring every title and
keeps App Auto-Patch. Approve the packages, then record the assignment again.

When a Mac leaves every assignment, BrewMDM first sends the preferences that ignore every title again. Until the Mac
shows that it has them, App Auto-Patch may still update the title and the list says so. BrewMDM then removes the App
Auto-Patch preferences and shows the Mac as withdrawn once it reports them gone. If App Auto-Patch was sent to the Mac,
remove the app first. The preferences stay until the Mac no
longer reports it, because without them it would manage every title.

BrewMDM sends App Auto-Patch only when the Mac's app inventory is less than a day old and shows none, or shows an older
copy that BrewMDM installed. It sends nothing while the Mac reports an app it cannot read, such as one still installing.
If the installer names a minimum macOS version, a Mac below it waits, and the assignment list says so.

When the definition files or App Auto-Patch do not install, the assignment list and the Mac's device record show **Failed**,
with the error domain and code when the Mac gave them. BrewMDM tries again, and the failure stays on show until the Mac
answers a later attempt. A Mac gets three attempts at each of the two under one assignment. After that nothing more is
sent. Correct the cause, then preview again and replace the assignment, even with the same settings: a new assignment gives
new attempts. Replacing a group's assignment sends the definition files again to every Mac in it.

If the Mac accepted App Auto-Patch but its app list never shows it, look first at whether
[Spotlight indexing is off](mdm-enterprise-applications.md#the-three-delivery-states) on that Mac.

A copy counts as BrewMDM's only when the Mac reports the build that BrewMDM's own installer carries, after that installer
was sent. It stops counting once an inventory shows no copy, or a build that BrewMDM did not send. Any other copy that the
inventory shows is left alone, including one that appears after the Mac refused the installer. Preferences already on the
Mac when such a copy appears stay there, and hold back every title, until the Mac leaves every assignment.

One app has one update owner on a Mac. While a catalogue assignment, an Apps and Books assignment or a managed app
declaration also delivers an app that you assigned to App Auto-Patch, BrewMDM holds that Mac and says so in the assignment
list. The other route keeps the app: App Auto-Patch goes back to ignoring every title and gets no more work on that Mac
until you end one of the two.

App Auto-Patch 3.x is a script and not an app, so the inventory does not show it. A Mac's background task report does,
on macOS 14 and later. BrewMDM holds a Mac whose report lists the 3.x launch daemon (`xyz.techitout.aap`), whatever its app
inventory shows, and sends it no new work. If the assigned title had started, the Mac goes back to ignoring every title.
Preferences then stay on that Mac until it leaves every assignment. To move that Mac, run `sudo appautopatch --uninstall` on it, or exclude it to keep 3.x. A Mac that has not
reported its background tasks cannot be checked. There the ignore-all preferences reach 3.x first, because both versions
read the same preference domain. They stop 3.x updating other titles, but it can still update titles that its own
settings list as required or optional, and its other settings still apply. The package then runs the 3.x uninstaller,
which removes that version and its settings. If someone other than root can change that uninstaller, or it fails, 3.x
can stay beside the new version.

Enrolling a Mac again removes the preferences but, unless the Mac was erased, not the app. BrewMDM cannot tell whether
the Mac was erased, so it leaves any copy it then finds alone. Without the preferences that copy manages every title. To
put the Mac back under the assignment, remove App Auto-Patch from it. Once the Mac reports no copy, BrewMDM applies the
preferences and installs its own again.

The assignment list marks a Mac where a copy that BrewMDM sent is still installed without BrewMDM's preferences: after
enrolling again, or once BrewMDM no longer counts the copy as its own and has withdrawn. The mark stays, whatever the
assignments now say, until the Mac no longer reports the app or BrewMDM manages the Mac again. BrewMDM never removes the
app. An installer that left for a Mac which then enrolled again without answering is not on record, so such a Mac is not
marked.

## Review group devices for bulk actions

On a group's **Members** tab, choose **Review devices for bulk actions**. The
inventory shows the group revision, membership records and matching devices.
Linked agent and MDM records can count as one device. Open **Why the record and
device counts differ** to inspect linked and excluded records. Load all matching
inventory pages before reviewing the full result, and check the eligible and
skipped enrolments before sending a command.

If the group revision cannot be confirmed during review or before submission,
no commands are sent. Refresh the inventory and review the group again.

## Delete a group

Open **Devices > Groups**, select the group and open **Assigned items**. Remove its
assignments before selecting **Delete group**. Deleting a group does not delete
its devices.

The groups list shows **Not counted** because its assignment view is partial and
does not include layers. Select that link to open the group's authorised assignment
read. **Assignment coverage notes**, when shown, explain missing sources or reads
that failed. A missing item in the list does not mean the group has no assignment.

If the console says an automatic agent rollout targets the group, choose another
target or turn off the rollout in the group that holds the Macs. If it says a
retained agent enrolment record prevents deletion, keep the group to preserve
the history, even if it has no members. The record does not necessarily mean
an agent enrolled successfully. Other retained references can also prevent
deletion.

If the group changed while you were viewing it, refresh the page and check the
group before trying again. A group managed in code must be changed there.

## Apps that a group change removes

When you save a change that takes a device out of a group, the console first asks
the server which apps and Mac profiles the device would lose. The preview names
each app, says how many devices lose it and names up to 50 of them. An app whose
assignment is kept in Git is marked. For each profile the preview shows its name,
identifier and the number of Macs that lose it. A shared privacy profile stays
when another assignment still contributes settings to it.

Confirm the removals to save the change, or cancel to leave the group as it is.
If nothing goes, the console saves the change without an extra step.

The console asks when you remove a device on the group's page or on the device's own
page, when you remove checked devices from a group in the device list, and when you
save new members or a new rule in the group editor. What goes depends on how the app
was installed and on what you change:

| App | New members in a static group | New rule |
| --- | --- | --- |
| Sent as a declaration | Goes when no other assignment gives the device the app. | Goes in the same case, when the group is next evaluated. |
| Sent as a command | Goes only if the assignment has **Remove when unassigned** on and nothing else keeps the app. | Stays installed. |

A package from the package catalogue stays installed in every case. The Mac only stops
getting new versions of it through that group, so the console does not list it.

The check is advice:

- It shows what would go now. Saving works it out again, and a device that changes in
  between can differ.
- It does not follow another group whose rule uses this one.
- For a rule, the server evaluates every device, which can take several seconds on a
  large fleet. The console says that it is checking.
- One check counts up to 10,000 app removals. Above that, the console says that the
  numbers are a minimum.
- If the check fails, the console says so and you decide whether to save.
- Without permission to read devices, you see the counts and no device names.

Agent credentials and Git do not go through this check. A [plan from
Git](configuration-from-git.md#apps-that-a-plan-removes) has its own list.

## Endpoint secrets and device groups

An endpoint secret that targets a device group is delivered to that group's
current members. Two authorities decide who receives it, and each is recorded
on its own:

- **Choosing the group** needs a browser session that holds
  `endpoint-secrets.manage` and signed in within the freshness window, the same
  authority that setting or rotating a secret needs. A secret's targets are fixed
  when it is set, so the endpoint secret audit's record of who set it is the
  record of who chose its groups. A group that an automatic agent rollout adds
  new agents to cannot be chosen, nor can a group whose rule takes in such a
  group: agents that enrol with no approval would receive the secret. The
  refusal names the group whose rollout it is. A rollout cannot choose a group
  that a secret is delivered to either, and a rule edit cannot take a rollout's
  group into one.
- **The group's members** follow the group's normal management rules. In the
  console, `device-groups.manage` governs membership edits, rule edits and
  on-demand evaluation. These actions do not need a fresh secrets session just
  because a secret targets the group, and they do not grant permission to choose
  a secret's targets. Existing group restrictions still apply. For a code-owned
  group, use fleet configuration apply to change its definition. The normal
  schedule adds and removes members of code-owned dynamic groups without an
  on-demand evaluation.
  An enrolment token, whether for one device or many, follows ordinary group
  placement: devices enrolling with it join its target group and receive that group's normal configuration,
  endpoint secrets included, with no fresh secrets session and whether a secret
  targeted the group before or after the token was issued. Each placement writes
  a group revision attributed to the token's minter alongside the token mint
  audit and the use record linking the enrolment to that revision. Revoking the
  token stops further enrolments and leaves already-enrolled devices in place.
  The older signed flow, where the agent is given the instance and
  authorisation IDs and binds the token to its key before claiming, cannot
  complete into a group that an undeleted endpoint secret targets, even if the
  group was untargeted when the token was issued. Each membership change writes a group
  revision with its author, and each recorded evaluation says whether a person
  or the schedule ran it. The audit log records a new group as
  `device-group.created`, and a change to its name, description, members or
  Brewfile priority as `device-group.updated`, naming the group, what changed
  and any agent credential. A scheduled evaluation that moves members is a
  `device-group.updated` event that names no person and has the trigger `schedule`. An
  enrolment that adds a device to its group is not in the audit log. Replacing a rule records who replaced it, when and the
  digest of the new rule. The audit log has the same edits, the first save included,
  as `device-group.rule.changed` with the group as the subject: the event carries
  that digest and never the rule, and an agent credential's edit also names the
  credential. A scheduled revision names that person, or the token's
  minter for a fleet configuration apply, whose own audit event names the token.

So treat `device-groups.manage`, a `fleet-config:apply` token and an
enrolment token for the group as able to change which devices receive a group's
secrets.
A rule also reads facts that other people can change (custodian, update ring,
installed packages, the OS version after an update, directory groups): a device
that newly matches joins at the next evaluation. For a secret that must not
follow such changes, target devices directly, or a static group with no
enrolment token whose managers you trust with it.

These rules also apply:

- An agent credential has its issuer's current authority and scope over a
  group that an endpoint secret targets, or that a managed package is offered to
  for self-service without approval. It may change the group's members or rule,
  evaluate it, and store any device fact its rule reads: a custodian, update ring,
  note, device detail, tag, migration wave, device correlation or custom attribute.
  A leaked credential could therefore move a device into a group that receives a
  secret. Permission is the control: each write needs the permission it needs from
  a person, and the credential stops working when its issuer loses both Owner and Admin roles. Each
  change is recorded against both the credential and its issuer. Revoke a
  credential you no longer use, and target devices directly for a secret that must
  not follow group changes.
- A verified correlation made by an agent credential counts the same as one made
  by a person for self-service and hosted package delivery. No one needs to
  confirm the binding again. Correlation changes are audited, and the device view
  shows the latest manual binding author. For an offer that does need approval,
  check the **Install enrolment** in Managed app requests. It shows the enrolment
  that will receive the package and the latest manual author of its current
  binding, when known. An agent credential can approve with its issuer's
  authority, and the approval is audited against that credential.
- An install, an approved request or an uninstall from an agent credential can wait
  for a script to run on the Mac. The server checks the credential and its issuer
  again before it sends the script or the package. If either no longer qualifies,
  nothing is sent and the request ends as `credential-ended`. After the package
  goes to the Mac, its post-install script still runs.
- An offer without approval is a standing choice, as an assignment is. An agent
  credential can make one with its issuer's authority. The offer stays
  live when the person who made it loses their role or account, or the credential
  ends: withdraw it
  (`POST /api/v1/mdm/package-catalogue/items/{itemId}/self-service-offers/{offerId}/withdrawal`)
  if it should end with them. The item's offers name who made each one.
- A rule answers questions about every device, so previewing, saving or
  evaluating one on demand also needs the authority that reads each fact it uses:
  `custom-attributes.read` for a custom attribute, `vulnerabilities.read` for an
  open vulnerability, `fleet.metadata.read` for the custodian and for directory
  group membership, `fleet.ring.read`
  for the update ring and `fleet.read` for every other fact. The rule editor
  offers only the facts the signed-in person may read.
- A custom attribute a device reports as null is unknown to a rule, as one it has
  not collected is. No comparison, `present` or `absent` predicate, nor the
  negation of one, matches the device. The macOS agent reports null for every
  attribute it does not collect.
- Changes to a group targeted by a live compliance check policy still need the
  policy's authority: an Owner must confirm with the organisation's identity
  provider within the current session. An Owner's agent credential needs no
  confirmation, as when it writes the policy.

## Security benchmarks

**Security > Standards > Benchmarks** shows the security benchmarks BrewMDM ships, rule by rule. Each
rule is enforceable (a configuration sets it and a posture check confirms it), check only (a posture
check confirms it) or unsupported, with the reason. Search or filter the rule catalogue and use its
page controls to see more results. A count of rules is not a verdict on a Mac.

- Import records the benchmark revision as a new version and creates its posture checks as a check
  policy assigned to no group. It needs the same Owner authority as a check policy. Nothing changes
  on a device until you assign the policy to a group. A device in an assigned group is held to that
  policy's checks instead of the platform default, as for any check policy.
- Open **Import history** to see the newest records first. Use **Older imports** to read back through the history. Each
  record shows the check policy revision it created and the one the policy is at now. When they
  differ, an Owner has changed or retired the policy since.
- A benchmark is reviewed for one major macOS version, with every release of it. A Mac with fresh
  authenticated evidence of another version is not applicable. A Mac with no fresh authenticated OS
  observation shows no evidence. Neither is a pass.
- Assign configuration sends the enforceable rules to a group as a standing profile assignment, under
  the profile assignment's own authority. Choose a group of Macs on the reviewed macOS version: the
  assignment does not filter the group. Posture, not delivery, says whether it took effect.
- Choose a Mac to see its result for each rule, with the reports it rests on and their age. A deviation is
  the posture result itself. Exceptions are granted, shown and expired as on the posture page. A rule with no verdict for
  the exact check shows no evidence, and an unsupported rule shows as not covered: neither is a pass.
- FileVault is not covered by the shipped benchmark: BrewMDM collects that it is on, but not that a
  user is prevented from turning it off. The FileVault posture check is unchanged.
- When a BrewMDM release changes a setting or check a shipped benchmark was reviewed against, the page
  says the benchmark is not offered and why. Imported revisions stay readable, and their checks show no
  evidence until a new benchmark release is imported.
