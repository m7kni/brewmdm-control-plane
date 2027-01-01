---
description: Keep groups, ADE profiles and profile, package and App Store assignments for a test and a production installation in one Git repository, and apply reviewed plans.
kind: guide
reader: operator
---

# Configuration from Git

You can keep part of your configuration in one GitHub repository and drive a test
installation and a production installation from it. Each installation compares the
repository with itself, shows you a plan, and changes nothing until an Owner or
Admin applies that plan.

## What Git can manage

| Kind                 | File                         | What Git holds                                                                        | What stays on each installation                                                                          |
| -------------------- | ---------------------------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `DynamicGroup`       | `groups.json`                | Name, description and rule                                                            | Which devices match                                                                                      |
| `StaticGroup`        | `static-groups.json`         | Name, description, serial numbers of the members and, if you want, the layer priority | Which of those devices have enrolled                                                                     |
| `ADEDefinition`      | `ade-definitions.json`       | Platform, release and Setup Assistant choices                                         | Apple account, enrolment address, support contact and device assignment                                  |
| `ProfileAssignment`  | `profile-assignments.json`   | Static group key, profile identifier, revision and digest                             | The profile file                                                                                         |
| `Setting`            | `settings.json`              | The value of a console setting                                                        | Saved connections and credentials, the repository connection, and anything that is not a console setting |
| `PlatformDefault`    | `platform-defaults.json`     | Which ADE definition is the default profile on macOS, iOS and iPadOS                  | Which devices are assigned, and a default profile that no `ADEDefinition` in Git made                    |
| `PackageAssignment`  | `package-assignments.json`   | Group key, package and its approved revision, and update choices                      | The package file, its approval and its delivery                                                          |
| `AppStoreAssignment` | `app-store-assignments.json` | Group key, app, licence type and install choices                                      | The Apps and Books location, its licences, app configuration, credentials and automatic updates          |

Git never holds secrets, configuration profile files or packages. Everything else
is still managed in the console: declarations, the contents of the package
catalogue, and the settings listed below as kept out of Git.

## Lay out the repository

Keep shared resources in `base`. Each installation uses one environment
folder as an overlay. A resource there replaces the entire resource with
that key in `base`. To change one field, copy the whole resource into the
overlay and edit the copy.

Start with three files. Put the example below in `base/groups.json` and
`[]` in each environment file to use the same group in both environments.

```text
base/groups.json
environments/preprod/groups.json
environments/prod/groups.json
```

For the saved connection, only these three files are required. Each folder
can also contain any of the other files in the table above. Use a JSON array
in each file. A missing optional file has the same effect as `[]`.

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "DynamicGroup",
    "key": "apple-silicon",
    "desiredState": "present",
    "spec": {
      "name": "Apple silicon Macs",
      "rule": {
        "predicate": {
          "fact": "architecture",
          "op": "equals",
          "value": "arm64"
        }
      }
    }
  }
]
```

To test a different group rule, put a copy with the same key and a new rule
in `environments/preprod/groups.json`. Production keeps the base rule unless
it has its own override. Removing the test override restores the base rule
at the next apply.

Use each key once per folder and keep the same kind across all three folders.
A duplicate, a changed kind or an unknown field can stop the plan even in
the other environment. If a key disappears from both the base and the chosen
overlay, the plan leaves the existing resource alone.

## Connect an installation

1. In **Settings > All settings > Features**, choose **Edit runtime settings** and find **Configuration from Git**. Set **Configuration
   repository** to `owner/repository`. **Configuration branch** accepts a branch,
   tag or commit and defaults to `main`. Set **Configuration environment** to
   `preprod` or `prod`. Saving the connection applies nothing.
2. For a private repository, also [save a token](#read-a-private-repository).

Do the same on the other installation with the other environment.

## Plan and apply a change

1. In **Configuration > Compare with Git**, open **Plan changes from Git** and choose
   **Prepare plan**. Check the commit and environment.
2. Review each change. Every row shows the resource here and the resource in Git.
3. Review **Differences between preprod and prod in Git**. It shows how the two
   environments differ at this commit, with both versions of each resource. The
   plan itself changes only this installation.
4. Apply the plan. In the console, choose **Apply plan**. It says how many
   resources will be created, changed and deleted, and asks once before it
   applies. If you signed in some time ago, you are asked to confirm in the same
   page first.

### Plan and apply from the command line

Set `BREWMDM_URL` to the console's HTTPS origin. Keep a `fleet-config:plan`
token in `plan.token` and a `fleet-config:apply` token in `apply.token`.
Restrict both files to the account running the command. Use a new plan
filename each time. The plan can contain device serial numbers.

```sh
brewmdm-fleet plan --git --server "$BREWMDM_URL" --token-file plan.token --plan-file plan.json
brewmdm-fleet diff --plan-file plan.json
```

Alternatively, use **Download plan** in the console and run only the
`diff` command with that filename. Review the changes and set `PLAN_DIGEST`
to the displayed `plan-digest` value without the surrounding quotes.
Save a fresh idempotency key in
`apply.key` for this change. A UUID is suitable.

```sh
brewmdm-fleet apply --server "$BREWMDM_URL" --token-file apply.token \
  --plan-file plan.json --plan-digest "$PLAN_DIGEST" --idempotency-key-file apply.key
```

If the response is lost, retry with the same file, digest and key.

Run `brewmdm-fleet --help` for commands or `brewmdm-fleet plan --help` for
the flags that command accepts. Use the matching server image's
`/usr/local/bin/brewmdm-fleet` or build it from the same source revision
with `just build-fleet ./brewmdm-fleet`.

For the HTTP equivalent, send `{"source":"connection"}` to
`POST /api/v1/fleet-config/plan` with the plan token. The saved environment's
overlay replaces each matching base resource. Review `plan.entries` and the
commit in `plan.sourceRevision`. For `POST /api/v1/fleet-config/apply`, send
the apply token and a fresh `Idempotency-Key`. Build one JSON object with
`root` and `files` from `bundle`, plus `planDigest`, `bundleDigest`,
`sourceRevision` and `expiresAt` from `plan`. Both requests take
`Content-Type: application/json`. Use the dedicated apply token even if
your client already has an agent credential.

### Read the command's output

Help and successful commands exit with 0. A failure exits with 1 and writes
an explanation to standard error. Use `--json` for automation and check the
exit status before reading standard output.

- `plan --json` and `diff --json` print the plan, including `planDigest`.
  The saved file also includes the bundle. Keep that file for apply.
  The extra comparison between environments appears in the human output
  of `plan --git` only. The saved file contains the chosen environment.
- `export`, `validate` and `apply` print JSON on success. Check the receipt's
  `sourceRevision` and `planDigest` against the reviewed plan.
- With `--json`, a server refusal includes `status` and `error`. A client
  failure returns `{"error":"fleet-client-error"}`. Read standard error for
  the next step.

### When to prepare a new plan

Either way you apply exactly the plan you reviewed. Apply does not read Git again.
The console applies only the latest comparison. If the server has compared again
and found something else, or the saved repository, branch or environment has
changed, prepare the plan again and review it. It refuses an expired plan, a plan for another
installation, and a plan whose groups, definitions or assignments have changed
since you prepared it. Either the whole plan is applied or none of it is.

Owners and Admins can prepare a plan, apply it and create both tokens. Operators
and Auditors can do none of these. The audit log names who applied, with the
repository commit and the plan digest. A token stops working when the person who created it
loses that role.

A group key is matched only to a group that an earlier apply bound to that key.
If a new group in Git wants a name that is already used here, the plan is refused
and names the key. Rename or delete the group here, choose another name in Git, or
[adopt it](#adopt-an-existing-group).

## Promote and roll back

1. Put the change in the `preprod` folder, then plan and apply it on the test
   installation.
2. Check the result there.
3. Move the change to `base` and remove the test override. Check for a
   `prod` override of the same key. It still wins over the new base.
4. Prepare a plan on the production installation, review it, and apply it.

To undo an overlay change, revert it in Git. If you remove an override,
the resource in `base` with that key takes effect again. Prepare a fresh
plan and check the commit and the restored values before applying with a
new key. Removing the last copy of a resource leaves it in place. Use
`desiredState: "absent"` for a resource that supports deletion. An ADE
profile that Apple has published stays with Apple.

## Pull and push

BrewMDM compares on a [schedule](#scheduled-comparison), after a push if you
[set up a webhook](#compare-soon-after-a-push), and when you prepare a plan.
All three use only the read token for a private repository. You can always
make changes in GitHub and review them there.

### Propose a dynamic group change

An Owner or Admin can open a pull request from a dynamic group that Git owns.
This is optional. Without a proposal token the group stays read-only.

1. On GitHub, create a separate fine-grained personal access token for the
   configuration repository only. Give **Contents** and **Pull requests**
   read and write access. Keep your existing read token. Anyone with the
   proposal token can change files and open or merge pull requests where
   repository rules allow. Protect your saved branch. BrewMDM only commits
   to a new branch and opens a pull request. It never merges.
2. In **Settings > All settings > Features**, enter it under **Configuration proposal token** and choose **Save proposal token**.
   The server encrypts it with the instance key and never shows it again.
   BrewMDM binds the token to the repository saved when you enter it. If you
   change repositories, save a new proposal token. You can remove it at any
   time. Plans and comparisons keep working.
3. Under **Devices > Groups**, open the group and choose **Propose a change**.
   Check the repository and branch. The editor starts from the current Git
   definition, which may be ahead of the group here. A proposal needs a branch.
   A tag or commit can still be used for planning.
4. Edit the name, description or rule. Keep secrets and device identifiers out
   of these fields. You can keep an existing device group, directory group,
   migration wave, custom attribute or custodian condition from Git. You cannot
   add or change one here because it can contain local IDs or personal data.
   For a shared group, choose this environment to add an
   override, or choose the shared file to change every environment that inherits
   the group. An existing override is edited in its own folder.
5. Choose **Open pull request**, then **View pull request on GitHub**.
   The commit uses your display name and a fixed address. For an agent
   credential whose issuer has no display name, the author is **BrewMDM agent**.
   The audit log links the proposal and pull request number to the issuer and
   credential for agent requests. BrewMDM never merges the change.
   After merging it, [plan and apply](#plan-and-apply-a-change) as usual.

If the branch moves or GitHub refuses the change, the editor keeps your draft.
Copy the edits you want to keep before discarding a stale draft and opening
the latest definition. If GitHub did not confirm the pull request, check for
a new branch or pull request there before trying again.

## Who owns an applied resource

An apply makes Git the owner of every group, ADE profile and assignment it names,
including those with no change. The console and the API then show the group or
assignment as read-only.

In an emergency an Owner can suspend that ownership and give a reason. The
suspension is audited. The next plan shows how the resource differs from Git, and
the next apply that includes it restores ownership.

## Read a private repository

1. On GitHub, create a fine-grained personal access token for the configuration
   repository only, with read-only access to its contents.
2. In **Settings > All settings > Features**, under **Configuration repository token**, paste it
   and save. An Owner who signed in some time ago is asked to confirm first.

The token is encrypted with the instance key before it is stored. No page, API
response, log or audit event shows it. It is sent only to the GitHub API, to read
the saved repository.

### Compare a public repository without connecting it

In **Configuration > Compare with Git**, **Compare groups from GitHub** reads a
public repository without the saved token. **Groups only** reads the three `groups.json` files. **All resources,
including settings** also requires `ade-definitions.json` and
`profile-assignments.json` in each folder. Use `[]` for empty files.
It reads static groups, settings and platform defaults where present.

This comparison leaves out package and App Store assignments. Use
**Plan changes from Git** on the saved connection to review those or apply
a change.

## Scheduled comparison

The server compares the saved repository with this installation every hour. It
also compares within a minute of a change to the connection or its token, and
after a plan is applied. **Plan changes from Git** shows the last result: the
commit, the time and what a plan would change. It also names each ADE profile in
Git that is not published yet, and why.

Preparing a plan from the saved connection also updates this result. To check
that the schedule or a webhook worked, wait for the new commit and comparison
time to appear **before** you choose **Prepare plan** or run `plan --git`.
Check that the result is current.

A comparison changes nothing. It does not apply, adopt or take ownership. If one
fails, the last result stays, marked out of date, with the time the failures
began and the reason. A comparison that needs an adoption or another decision
fails in this way, and preparing a plan says why.

## Compare soon after a push

A GitHub webhook is optional. With one and a saved repository token, the server
compares within about a minute of a push to the saved branch, instead of within the
hour. Without a token a push changes nothing. GitHub must be able to reach
`POST /api/v1/fleet-config/git-webhook` on the public origin. If an access proxy or
a firewall guards that origin, let this one path through. Otherwise leave the webhook
out and rely on the schedule.

1. In **Settings > All settings > Features**, under **GitHub webhook**, choose **Create webhook
   secret**. An Owner who signed in some time ago is asked to confirm first. Copy the
   payload URL and the secret. The secret is shown once.
2. On GitHub, open the webhook settings of the configuration repository and add a
   webhook. Paste the payload URL and the secret, set the content type to
   `application/json`, and choose only the push event.
3. GitHub sends a test delivery. Under the webhook's recent deliveries it shows a
   `202` response when the secret matches, and `401` when it does not.
   The test delivery is a ping. It checks the secret and starts no comparison.
4. Push a change to the saved branch. In the push delivery, look for `202`
   with `"result":"queued"`. An ignored push also returns `202`. Check the
   [last comparison](#scheduled-comparison) for the pushed commit.

The server checks the signature of every delivery and refuses one that does not
match. A delivery can only ask for a comparison. It supplies no configuration, and
nothing is applied. Several pushes close together lead to one comparison. If a
delivery is lost, or is larger than 1 MiB, the hourly comparison finds the change.

GitHub allows few requests an hour without a token, and each comparison makes
many. Plans that people prepare use the same allowance. So without a token, a push
waits for the hourly comparison. To compare a public repository sooner, save a
repository token too.

**Replace secret** stops the old secret at once, so put the new one on GitHub
straight away. **Remove webhook** refuses all deliveries. Delete the webhook on
GitHub as well.

## Keep a static group in Git

A `StaticGroup` names its member devices by serial number. Keep these groups in
`static-groups.json`, beside `groups.json`:

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "StaticGroup",
    "key": "design-studio",
    "desiredState": "present",
    "spec": {
      "name": "Design studio",
      "layerPriority": 20,
      "serialNumbers": ["EXAMPLE0001", "EXAMPLE0002"]
    }
  }
]
```

To try this without targeting any devices, use a new key, an unused group name
and `"serialNumbers": []`. Check that the plan creates an empty group. An empty
list on an existing group removes all its members.

A serial number identifies a real device. Keep these files in a private
repository only. BrewMDM shows serial numbers in the plan and in the downloaded
plan file, and never writes them to a log.

- `serialNumbers` is the whole membership. A device that is in the group here and
  not in the list leaves it. Letter case does not matter, and a repeated serial
  refuses the plan.
- To give one environment different devices, put the whole group in that
  environment's folder with the same `key`.
- `layerPriority` is optional. The group needs a priority before it can take a
  [profile assignment](#assign-a-profile-from-git). Without the field, the
  priority is set outside Git and a plan leaves it alone. With it, the group's
  page shows the priority as read-only, and other changes to it are refused until
  you suspend Git's ownership of the group.

For each group, the plan lists the devices that join, the devices that leave and
the devices that are **waiting**. A waiting serial names no device enrolled on
this installation. It does not stop the plan. Once the device enrols and its
serial number is known, the next comparison shows that it would join, and it joins
when you apply that plan.

If MDM knows the serial, the group uses the MDM enrolment until the
agent link is confirmed.
If only one agent reports the serial and no MDM enrolment has it, the plan
marks it **reported by the agent only**. If two agents report that serial,
neither joins. An existing member stays in the group while the serial is
ambiguous. A member with no usable serial number leaves the group.
The plan shows how many leave.

A device that enrols, leaves management or changes its group after you prepared
the plan makes the plan stale. Prepare it again.

#### Static groups in an export

`brewmdm-fleet export` writes every static group, whether or not Git manages it:

- A group whose members all have an agent lists them by `members`, the ids they
  have on this installation.
- A group that has a device without an agent, such as an iPhone, lists every member
  by `serialNumbers`. Keep such an export private too.

If a member cannot be identified with certainty, the command lists its local id
and the reason under `omittedMembers` in both the group file and the command
output. The other members stay in `serialNumbers`. A device may have no usable
serial number, have left management or have gained an agent. A serial may also
name several devices, or an agent may have reported it without a confirmed link.

A group with `omittedMembers` is read-only. Applying the unchanged export leaves
all its members in place. Check the listed devices, confirm any correct agent
links and export again before editing the group. To work on other groups, name
their keys in the scope file. API clients can request this report with
`"reportOmissions": true`. Without it an incomplete group stops the export.

All static groups in one export or plan can have about 215,000 members together. A
device counts once for each group it is in. That is the room in one bundle of 8 MiB,
which the other resources share. If you have more, export the groups in parts by
`keys`.

#### Apps that a plan removes

A device can lose an app when it leaves a group or when you withdraw an App Store
assignment. The plan lists each app and the devices it would leave, after every
other change in the plan. Read that list before you apply. Removal can delete local app data that reinstalling the app will not restore. The console's
confirmation names them again; `brewmdm-fleet` does not ask again. A device keeps
an app that another assignment still gives it.

How BrewMDM installed the app decides what happens:

- **By command:** the app goes only if `removeOnUnassign` was already on before the
  plan. BrewMDM first asks the device whether it manages the app, and removes only
  an app that it does. For each removal the audit log names the person who applied
  in the console, or the owner who created the apply token and the token. That
  person needs permission to remove apps on every device, or the apply is refused.
- **By declaration**, on devices that support it: the app goes when its last
  assignment does, whatever `removeOnUnassign` says. The list also names a device
  that was offered the app and has not installed it.

The plan does not list apps that a dynamic group may remove later
because its rule uses this group.

When you change a dynamic group's rule, the plan shows the rule change. BrewMDM
works out which devices belong to the group after you apply the plan. If the
group assigns an App Store app, the plan and the confirmation warn that devices
which leave may lose the app. The plan cannot list those devices in advance.

One plan can make at most 10,000 app removals, counting each app on each device. A
change that makes more is refused when you prepare the plan, and nothing changes.
Take fewer devices out of their groups, or withdraw fewer assignments, apply that
plan, and then change the rest.
Devices that leave without losing an app do not count.

The console works out the same list before it saves a [change to a
group](device-administration.md#apps-that-a-group-change-removes), and marks the apps
whose assignment is kept in Git.

Taking a group out of Git leaves the group and its members in place. To delete it,
set `"desiredState": "absent"` and leave out `spec`. Apply refuses the whole plan
while something still uses the group.

## Define an ADE profile from Git

An `ADEDefinition` publishes an Automated Device Enrolment profile to Apple. Keep
definitions in `ade-definitions.json`, beside `groups.json`:

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "ADEDefinition",
    "key": "office-macs",
    "desiredState": "present",
    "spec": {
      "profileName": "Office Macs",
      "platform": "macos",
      "osMajor": 27,
      "osMinor": 0,
      "isMandatory": true,
      "isSupervised": true,
      "isMdmRemovable": false,
      "awaitDeviceConfigured": true,
      "skipSetupItems": ["FileVault", "Siri"]
    }
  }
]
```

Each installation uses its own Apple account, enrolment address and support
contact, so none of them is in Git.

Apple's profiles cannot be edited. A new key, or a change to one, publishes a new
profile. An earlier profile is not changed or retired, and devices and platform
defaults keep the profile they use. Move them on the enrolment profiles page once
Apple has published the new one.

Applying a plan records the request, and the server sends it to Apple a moment
later. The next plan shows the definition as waiting for Apple, published or
refused with a reason. A refused definition is asked for again by the next plan
you apply. Until then, the profile Apple published last stays in use.

If the installation has no Automated Device Enrolment token, the plan lists the
definition as left out. You can still apply other changes in that plan. After
you connect Automated Device Enrolment, prepare a new plan.

Apple takes one profile change at a time. A plan therefore carries at most one
new or changed definition and lists the others as left out. Apply it, then
prepare another. A definition that Apple keeps refusing holds back those after it
in key order until you correct it in Git.

An existing profile cannot be adopted, and `absent` is refused. Taking a
definition out of Git leaves its profile with Apple.

## Assign a profile from Git

A profile assignment pins one numbered revision of a library profile to a static
group. This is a configuration profile from the library. An ADE definition
cannot take its place. Keep assignments in `profile-assignments.json`, beside
`groups.json`:

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "ProfileAssignment",
    "key": "engineering-wifi",
    "desiredState": "present",
    "spec": {
      "groupKey": "engineering",
      "payloadIdentifier": "com.example.wifi",
      "revision": 2,
      "contentDigest": "<SHA-256 of the profile file, in lower-case hex>"
    }
  }
]
```

Each installation needs three things before the plan can be prepared:

- the profile in its library, at that revision and with exactly those bytes;
- a static group for `groupKey`, either
  [in the same repository](#keep-a-static-group-in-git) or
  [adopted from a local tree](#adopt-an-existing-group); and
- a layer priority on that group, from `layerPriority` in Git or from the console.

One plan can create a group, set its priority and assign a profile to it. Apply
does them in that order.

If one is missing, the plan is refused and says which. To move a group to another
revision, change `revision` and `contentDigest` together. The profile and the
group of a key never change: use a new key for another profile or group. Taking
a profile assignment out of Git leaves it on the group, and `absent` is refused. To
remove one, take it out of Git, suspend its ownership, then remove it in the
console.

If the group already has the profile, the plan is refused until you adopt that
assignment or remove it.

An applied assignment is owned by Git. The console and the API refuse to move or
remove it, and a withdrawal of the whole profile is refused too. In an emergency
an Owner can suspend its ownership: open **Group assignments** on the profiles
page, choose **View delivery**, then **Suspend code ownership** and give a
reason. While it is suspended, the next plan shows an update that puts back the
revision in Git, and a plan reviewed before the suspension is stale. The next
apply that includes the assignment restores ownership.

A plan does not check whether a device has already had different content under
the same profile UUID. Apply does, and refuses the whole plan. Give each new
revision its own `PayloadUUID`.

## Assign a package or an App Store app from Git

These two kinds say which catalogue packages and App Store apps a group receives.
Keep package assignments in `package-assignments.json`:

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "PackageAssignment",
    "key": "engineering-editor",
    "desiredState": "present",
    "spec": {
      "groupKey": "engineering",
      "installerIdentifier": "com.example.editor",
      "versionPolicy": "fixed",
      "contentDigest": "<SHA-256 of the package, in lower-case hex>",
      "deadlineDays": 7
    }
  }
]
```

`fixed` pins the approved revision with that digest. `follow-approved` takes no
digest and follows the revision promoted on each installation. The other fields
are optional and mean the same as in the console: `mode` (`required` or
`update-only`), `releaseDelayDays`, `deadlineDays`, `minimumOsVersion` and
`prerequisiteInstallerIdentifier`.

An installer identifier names the live catalogue entry. A retired entry does not
count, so a file that names only a retired package is refused as not in the
catalogue. If a package is retired and added again, a key that already has an
assignment stays with the retired entry: set that key to `absent` and declare the
assignment under a new key.

A requirement moves by itself. If the package that
`prerequisiteInstallerIdentifier` names is retired and added again, the next plan
changes the assignment to need the entry added again, and says why. Until you apply
it, a Mac still waits for the app of the retired entry. If the package is only
retired, the plan is refused: add it again, or take the requirement out of Git.

Keep App Store assignments in `app-store-assignments.json`:

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "AppStoreAssignment",
    "key": "engineering-notes",
    "desiredState": "present",
    "spec": {
      "groupKey": "engineering",
      "adamId": "1234567890",
      "pricingParam": "STDQ",
      "installMode": "required"
    }
  }
]
```

`installMode` is `required` or `optional`. `removeOnUnassign` and
`removeOnUnenrol` are off unless you set them to `true`.

### What the plan checks

`groupKey` names a static or dynamic group that an earlier apply bound here, or one
that the same plan creates. The plan is refused, and says why, if this installation
does not have:

- the group;
- the package, or the pinned revision, or an approval of that revision; or
- the app in an Apps and Books location.

It is also refused for a package that another route delivers, such as App
Auto-Patch. Manage those in the console.

**Affects** shows how many enrolled devices each change reaches. For an app it also
shows how many licences are short. Both count the devices that are in the group
now, so they leave out devices that join or leave by the same plan. A shortfall
does not stop the plan.

Git never calls Apple and cannot switch licence allocation on or off. The existing
background job keeps licences in line with group membership, as in the console.
When the last group is withdrawn, allocation for that app is turned off, also as in
the console. Applying a plan never buys a licence.

An apply is refused if the person who created the apply token could not make the same
change in the console. That includes an Admin who is limited to some device groups.

If more than one location has the app, assign it to the group in the console first
and then adopt that assignment. The plan cannot choose a location.

### Change or withdraw an assignment

Change any field except the group and the package or app. For another group,
package or app, use a new key.

To withdraw an assignment, set `desiredState` to `absent` and remove `spec`, then
plan and apply. Taking the entry out of the file leaves the assignment in place.
Withdrawing a package does not uninstall it. Withdrawing an app can: the plan names
[each app that it removes](#apps-that-a-plan-removes) and the devices.

An assignment that the console made is not changed until you
[adopt it](#adopt-an-existing-group).

### Propose an assignment change in the console

Open the package in **Software > Catalogue > Signed packages** or the app in **Software > Catalogue**. Each assignment that Git
owns shows **Code-owned** and the commit that last set it. An Owner or Admin
can choose **Propose a change** beside the assignment. Without a
[proposal token](#propose-a-dynamic-group-change), it stays read-only. Choose **Save a proposal token** to open the setting.

The editor reads the saved branch, which may be ahead of this installation.
Check the group and item, then edit the install mode. For a package you can
also change the version policy, update timing, minimum macOS version and
prerequisite. For an App Store app you can choose whether to remove it on
unassignment or unenrolment.

For a shared assignment, choose the shared file to change every environment
that inherits it, or this environment to add an override. If an override
already exists, the editor changes only that file. Choose **Open pull request**
and choose **View pull request on GitHub**. The assignment here changes only when
you merge, plan and apply. If GitHub refuses the change or the branch moves,
the editor keeps your draft and explains why.

App configuration, credentials and licence allocation stay on this installation.
An Owner can choose **Suspend code ownership** in an emergency.

## Adopt an existing group

Adoption brings a group made in the console under its key in Git. The group keeps
its assignments and history. A dynamic group adopts a dynamic one, and a static
group adopts a static one.

1. Give the group in Git the same name as the group here.
2. Prepare the plan. The refusal lists each existing group it could adopt.
3. Tick the groups to adopt and prepare the plan again. With the command line,
   add `--adopt macs,shared` to the [plan command](#plan-and-apply-from-the-command-line)
   for keys `macs` and `shared`.
4. Review each `adopt` entry. If the rule, the members or the description here
   differ from Git, applying the plan replaces them with those in Git.
5. Apply the plan as usual. The group is then edited in Git and read-only here.

The plan holds the identity of the group you reviewed, not its name. If that
group is changed, deleted, replaced or bound to another key first, the plan is
stale and nothing is applied. Each adoption is recorded in the audit log. A
binding never moves to another key or group, and only deleting the group removes
it.

A local tree can adopt a static or dynamic group too. Add `adopt` to
`fleet.json`, with the `imported-` key that an export gives the group:

```json
{ "adopt": [{ "key": "engineering", "from": "imported-staticgroup-<group id>" }] }
```

This names a group on one installation, so do not keep it in a shared
repository.

Assignments are adopted in the same way. An assignment is matched by its group and
its profile, package or app, not by its name.

## Set console settings and platform defaults from Git

`settings.json` names each console setting by its key, as
`GET /api/v1/settings/runtime` lists it, with the value the console would accept.
`platform-defaults.json` names the default Automated Device Enrolment profile of
a platform (`macos`, `ios` or `ipados`) by the key of an `ADEDefinition`. Both
files follow the same `base` and environment layout as the others.

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "Setting",
    "key": "organisation-name",
    "desiredState": "present",
    "spec": {
      "setting": "organisation.displayName",
      "value": "Example Organisation"
    }
  }
]
```

```json
[
  {
    "apiVersion": "config.brewmdm.io/v2",
    "kind": "PlatformDefault",
    "key": "mac-default",
    "desiredState": "present",
    "spec": { "platform": "macos", "definition": "office-macs" }
  }
]
```

A plan shows the value in force and the value Git asks for. A setting or platform
that Git does not name is left alone, and removing an entry does not undo it:
`absent` is not accepted for either kind.

Git may set these operating settings, and no others:

- `organisation.displayName`, `organisation.helpDeskName`,
  `organisation.helpText`, `organisation.privacyPolicyLink`,
  `organisation.supportEmail`, `organisation.supportLink`,
  `organisation.supportPhone`
- `compliance.criticalVulnerabilityGraceDays`,
  `compliance.evidenceMaximumAgeSeconds`, `compliance.minimumHomebrewVersion`,
  `compliance.offlineDeadlineSeconds`, `advisory.providersEnabled`,
  `vulnerabilities.remediationDays.critical`,
  `vulnerabilities.remediationDays.high`,
  `vulnerabilities.remediationDays.medium`,
  `vulnerabilities.remediationDays.low`
- `homebrew.allowLocalWrites`, `customAttributes.scriptIntervalSeconds`,
  `packages.releaseCheckIntervalSeconds`, `mdm.appAutoPatch.rolloutOptIn`,
  `mdm.freshMac.releaseChannel`
- `mdm.declarative.automaticEnablement`,
  `mdm.enrolment.identityRenewalDays`, `mdm.ade.activationLock`,
  `mdm.ade.automaticRelease`, `mdm.ade.defaultTimeZone`,
  `mdm.ade.deviceNameTemplate`, `mdm.ade.macosMinimumVersion`,
  `mdm.ade.migrationHoldMinutes`, `mdm.ade.syncIntervalSeconds`,
  `mdm.ade.fullSyncIntervalDays`
- `mdm.fileVault.rotateAfterReveal`,
  `mdm.fileVault.rotateAfterRevealDelaySeconds`,
  `mdm.localAdmin.revealDelaySeconds`, `mdm.localAdmin.maximumAgeDays`,
  `mdm.lostMode.locationRetentionSeconds`
- `mdm.inventory.certificateExpiryThresholdDays`,
  `mdm.inventory.certificateListCadenceSeconds`,
  `mdm.inventory.deviceInformationCadenceSeconds`,
  `mdm.inventory.hideInactiveAfterDays`,
  `mdm.inventory.installedApplicationsCadenceSeconds`,
  `mdm.inventory.profileListCadenceSeconds`,
  `mdm.inventory.securityInfoCadenceSeconds`
- `notifications.endpointStoppedReportingSeconds`,
  `notifications.purchasingExpiryAlarmDays`,
  `maintenance.quota.batchSize`, `maintenance.quota.cadenceSeconds`,
  `maintenance.transient.batchSize`, `maintenance.transient.cadenceSeconds`,
  `system.shutdownDrainSeconds`

These stay out of Git, and a plan that names one is refused with its key:

- the outgoing mail, package storage, repository token and repository webhook
  connections, which hold credentials;
- the repository, branch and environment this installation reads
  (`fleet.git.*`), so that a commit cannot point it somewhere else;
- the Apple Business connection (`mdm.appleBusiness.binding`), because its key
  is saved in one installation only. Set it there in **Settings > Setup**;
- settings that decide who gets in or may enrol: `sessions.*`, `apiTokens.*`,
  `enrolmentPage.enabled`, `enrolmentPage.scimGroups` and `mdm.accountDriven.*`;
- settings that decide what this installation trusts or where it sends a
  credential: `mdm.push.signingEndpoint`, `mdm.ade.platformSso.*`,
  `mdm.enrolment.identityProtocol`, `mdm.homebrewInstaller.pin`,
  `mdm.freshMac.agentPackage`, `mdm.freshMac.preparationPackage`,
  `mdm.managementApp.appStoreId`, `mdm.managementApp.bundleId`,
  `packages.approvedPublisherTeams` and `auditStream.allowPrivateDestinations`;
- any other key, including a setting added by a later release until that release
  admits it.

A value passes the same checks as in the console. A changed setting appears
in its history and in the audit log, attributed to the person who applied the plan
in the console or who issued the credential.

Only an Owner may choose a platform default in the console, so only an Owner,
or an Owner's credential, can apply a change to one, start managing one from Git,
or take one back after a suspension. A setting that an Owner suspended also needs
an Owner to take it back. For anybody else the plan read from the repository
connection and the apply are refused with `owner-required`, and the reason names
the setting or platform. A change is recorded in the audit log with the person or
the apply credential that made it.

An apply never waits for a console save of a setting or default it declares. It
stops with `apply-conflict` and changes nothing, so apply the plan again.

A platform default waits until Apple has published the definition it names, so a
new definition and its default take two plans. When a definition changes, the
default keeps the earlier profile until a plan made after Apple publishes the new
one.

After an apply, the console shows these settings and defaults as read-only. An
Owner can suspend ownership of one to edit it, as for other applied resources.
Git takes a suspended setting or default back only when an Owner's credential
applies the plan.
