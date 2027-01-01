---
kind: guide
reader: operator
---

# Choose a software delivery path

Choose a delivery path by what you want to change. On Linux, a live agent session that supports changes lets you [change one formula on one device](../homebrew-management/index.md#change-one-formula-on-linux). Group delivery and self-service requests do not apply.

On Macs, Homebrew policy controls which operations the agent may run. Signed packages and Apps and Books use Apple MDM to
deliver software. [App Auto-Patch](../../device-administration.md#third-party-patcher-profile)
updates apps already on a Mac.

## Decide a request

Open **Software > Requests**. Check which kind of request you have before
approving it. On a Mac's **Software** tab you can also see **Self-service
requests** for signed packages and **App Store requests** for that Mac.
Use **View managed app requests** to return to the decisions.

In **Managed app requests** and **App Store requests**, use **Search requests**
to find an app or Mac by name, or enter a complete device or enrolment ID. Name
searches are case-insensitive and match part of a name. The managed app list
also lets you filter **Request state** to **Awaiting approval** or **Not awaiting
approval**. A request links to the Mac by name when one is available, or by
device ID otherwise.

### Homebrew catalogue and requests

Start in **Software > Installed** to inspect what devices report. Catalogue
metadata and [availability by platform](../homebrew-management/index.md#check-package-availability) help you decide what to allow, but neither proves
that a package is installed. Look at the device's accepted inventory for that.

The software workflow links also lead to managed software, updates, requests and
Homebrew policy. **Managed software** shows configured iPhone and iPad apps
separately from Apps and Books observations. Licence records are observations,
not proof of installation.

**Approve** saves a policy proposal. If you can activate policy, **Approve
and activate** also changes what future operations can admit. Check the
fleet revision before confirming. If it changed, refresh and review again.
Neither action queues an install. See [Homebrew policy enforcement](../../homebrew-policy-enforcement.md).

### Signed packages and App Store apps

For a signed package, [check the offer](#managed-package-self-service).
Approval can start an install on one Mac. For an [Optional App Store app](#optional-apps-and-the-management-app),
the assignment already gives permission.

## Managed signed macOS packages

Start in **Software > Catalogue > Signed packages** when you want a repeatable MDM delivery
of a signed `.pkg`. Admission verifies the installer against a trusted publisher
and saves an immutable revision. Approval applies to that exact revision;
promotion makes an approved revision the one that following assignments use.
None of these steps alone queues an install.

Assign a Mac or device group to a fixed approved revision or let it follow the
promoted revision. Use **Reconcile now** to evaluate delivery. Conflicting
assignments queue nothing. Reconciliation uses fresh app inventory to decide
whether delivery is needed; it does not downgrade a Mac. A directly imported
PKG with a stable, versioned vendor URL can be delivered from that URL. For an
upload or a [vendor ZIP import](../../mdm-enterprise-applications.md#import-a-vendor-zip),
the catalogue hosts the verified PKG. For a one-off delivery that does not use
the catalogue, see [Deliver a package from the console](../../mdm-enterprise-applications.md#deliver-a-package-from-the-console).

Each item has one **delivery route**, and only that route acts on it. **Install
command** (the default) covers assignments, one-off installs and companion
self-service. **Apple declaration** covers the system install view.
**App Auto-Patch** reserves the title for the patcher. You still need to
assign the patcher separately. To change routes, withdraw assignments and
self-service offers, detach scripts and wait for any install or patcher
withdrawal to finish. Choose **Change delivery route** on the item.
Withdrawing a package assignment leaves installed software in place.

### Check for a release

BrewMDM checks vendor metadata on a schedule for built-in titles with a
reviewed source. Use **Check upstream version** for a fresh metadata check
without downloading an installer. Scheduled checks also stop there unless
an Owner has chosen **Follow latest verified release**.

With that policy, the server downloads, verifies and stages a newer release
on schedule. Look for the staged revision in the item's release history.
Scheduled checks never approve or promote it. Choose **Manual approval** to
stop scheduled downloads. If the original Owner is no longer active or the
server has no record of who authorised the policy, an Owner can switch to
manual approval and then enable the policy again.

Under **Curated import policy**, check the policy before choosing **Check
and import latest release**. **Manual approval** stages the revision for
review. Once you have promoted a verified revision, **Follow latest verified
release** can approve and promote a strictly newer verified import. Check
which assignments follow promotion before you enable it.

### Run package scripts

On an item delivered by install command, open **Scripts** and choose
**Change scripts**. You need permission to manage software and to read and
manage scripts. Only active library scripts that run as root are available.

1. Choose a script for **Before install**, **After install** or **Uninstall**.
2. Read the version shown below each choice. Check its interpreter, time-out,
   parameters and commands. If a version cannot be read, choose **Try again**.
3. Choose **Approve and save**. If the script changes, approve the new version
   here before the package can run it.

BrewMDM sends the package only when the first script ends with exit code 0.
The second runs after inventory shows the new version. The assignment is
complete when that script also succeeds. A failed script is tried again like
a failed delivery. **Retry script** allows more attempts without sending the
package again. The Mac needs a BrewMDM agent that can run scripts.

One-off and self-service installs run the same scripts in the same order. Each
script gets one try there. **Asked for on one Mac** on the item shows how each
install went, and to try again you ask again.
The rows show Mac names and serial numbers when available. Choose **View output**
on a reported script step to inspect its output, and **Try again** if the output
could not be read.

An item can also have an **uninstall** script. To run it, open the Mac's MDM record and
choose **Configuration**. Under **Signed package delivery > Install from catalogue**,
select the **Catalogue title** and choose **Uninstall**. You need
`software.manage`. The Mac must not be assigned the title, or BrewMDM would install
it again. The uninstall is done when the Mac no longer reports the app.

Read a delivery's queue entry, device acknowledgement and inventory verification
separately. An acknowledgement does not establish installation. Verification
checks the expected app and version in the Mac's inventory; it is not a read-back
of the installer bytes.

### Managed-package self-service

On a signed package item, use **Self-service** to offer a deliverable revision
to a device group. An offer is not an assignment: nothing is queued just because
a device belongs to the group. On an eligible Mac, open **Software > Catalogue**
in the companion and choose **Packages and App Store**. The companion submits the
request through the daemon; the control plane delivers the package through MDM.

From Mac agent 0.3.70, each row says what the Mac already has. A current app has no
button, an older one offers **Update** and a missing one offers **Request**. **Installed
version: Unknown** means that the server has no recent app list from the Mac. The Mac
can still ask, and the server checks a new list before it delivers.

In **Software > Requests**, look under **Managed app requests**. Unlike a
Homebrew catalogue approval, this decision concerns an install on the requesting
Mac, not a policy proposal. Check the enrolment before approving. Use **Refresh**
to see new device evidence without leaving the page. Only installed app
inventory can confirm an install. The request ID matches the subject on
its request and decision audit entries.

For the managed-package and App Store request APIs, repeat the same Mac, search
and state filters when using a continuation cursor. Start a new query when you
change a filter. After upgrading, discard saved cursors for filtered request
lists and start again; the server rejects the old cursors.

An offer without approval pins an approved revision and lets an eligible Mac's
request proceed without another operator decision. Treat the group's membership
as part of delivery authority. See the [operator guide's protected-group rules](../../device-administration.md#endpoint-secrets-and-device-groups)
before delegating membership or device correlation, and withdraw the offer when
that standing authority should end.

For companion self-service, leave the Mac enrolment field blank when
creating the offer. Entering an enrolment selects Apple's system view.

### Offer a signed package in Apple's system install view

You need a supervised Mac running macOS 26.4 or later with declarative management
enabled. Deploy a management app as a required managed app before offering
packages. Its developer needs Apple's **Managed App
Installation UI** entitlement for [ManagedAppDistribution](https://developer.apple.com/documentation/managedappdistribution).
The app must display [ManagedPackageView](https://developer.apple.com/documentation/managedappdistribution/managedpackageview).

1. In **Settings** under **Management app**, enter the app's bundle ID. This
   lets BrewMDM check the Mac's report. It does not install the app or set
   `RequiredAppIDForMDM`, which takes a numeric App Store ID.
2. On the signed package item, choose **Apple declaration** as the delivery
   route. Under **Self-service**, select a group containing the Mac, pin an
   approved revision and choose **Install when a Mac asks (pinned revision only)**.
3. Enter the Mac enrolment ID. Check both the Mac's eligibility and the
   management app status. If the app is missing from the current report,
   check the bundle ID and confirm that the app is installed and managed.
   The report cannot verify the app's entitlement.
4. Choose **Offer in self-service**. Only that Mac receives the declaration.
   To renew an expired offer, select the same group, revision and Mac and
   choose **Refresh system install offer**. This keeps the same version.

Open the management app on the Mac to check that the package appears.
Use [Apple's system view](https://developer.apple.com/documentation/devicemanagement/displaying-managed-apps-and-packages)
to start installation and watch progress. In the device record, check
**Configuration > Reported facts** for `package.list` and
the management app's `app.managed.list` status. An `optional` report alone
cannot confirm discovery, installation or an update. Withdrawing the offer
leaves the installed app in place and may leave an installation in progress.

## Configure the management app on iPhone and iPad

The app for iPhone and iPad has no sign-in and no address field. It learns its
server from managed app configuration, which BrewMDM builds itself. To show
Optional apps, use a signed management app with Apple's [Managed App Installation UI entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.managed-app-distribution.install-ui)
that displays `ManagedAppView`.

1. In **Settings** under **Management app**, enter the bundle ID for the build
   you distribute. The BrewMDM Custom App and the public build use separate
   App Store records.
2. For new account-driven enrolments, also enter the numeric
   [App Store ID](../../mdm-enrolment-profile.md#name-the-management-app-at-account-driven-enrolment)
   from the same record. This leaves existing enrolments unchanged.
3. In **Software > Catalogue**, assign that app as **Required** through Apps and Books.
   You need the chosen build to be available to your organisation through Apps
   and Books. Installing it from TestFlight alone does not confirm managed
   distribution.

On every iPhone and iPad that has the app managed, the app's configuration then
carries `ServerURL`, the configured device origin, and `OrganisationName`, the
organisation name from **Settings**. A key with no value is left out. If you
give the same app a configuration of your own in the Library, your keys are
kept and BrewMDM's two keys win a clash. A change to the origin or the
organisation name reaches enrolled devices at their next check-in, without
re-enrolment. A Mac and a device without the app receive nothing.

## Apps and Books

Use **Settings > Setup > Set up Apps and Books** to register a dedicated Apple
location as Owner. Use the token for that location only if another management
service is not using it. The token is sealed and is not shown again. Use
**Register a location**, then **Check token with Apple**. Verify the location
before you choose **Register location**.

### Assign to one device

1. Open the device's **Software** tab. Under **Apps and Books installs**,
   choose **Assign an app to this device**.
2. In **Software > Catalogue**, choose **View details** for the app. Check the
   selected device under **Direct device assignment**.
3. Review **Automatic updates** and choose **Assign to this device**. This
   requests a licence and a Required install. Check the result on
   the device's **Apps and Books installs** panel.

**Withdraw direct assignment** leaves group assignments in place. If the
last assignment goes, the app can disappear. For a command install with
**Remove when unassigned** saved, use **Review withdrawal and uninstall**
to check and confirm removal separately.

### Assign to groups

In **Software > Catalogue**, open **View details** for an app, select the groups
and choose the install mode.
For a new eligible **Required** assignment,
**Allocate licences for these groups** is selected.
Clear it before saving if you want to use only licences
already assigned to devices or people. An untouched choice turns off when you switch to
**Optional**. Optional assignments can still allocate licences if you select the
option yourself. Changing the mode does not replace an explicit or saved licence
choice. Direct API calls do not get this console default.

With allocation on, BrewMDM requests licences for eligible devices, including
those that join the groups later. It retries failed requests within a bound.

### Who gets the licence

For a direct assignment or a group assignment with allocation on, the enrolment
determines who holds the licence:

- With Device Enrollment, an iPhone, iPad or Mac needs a serial number no other
  enrolled device shares and the right to install apps. The device holds the licence.
- With User Enrollment on a personal iPhone or iPad, BrewMDM registers the
  enrolment's Managed Apple Account with the Apps and Books location. Once Apple
  associates the account, BrewMDM requests a licence for the person. Devices
  enrolled with that account share one licence for each app in that location.
  You do not need to name a management app to license a Required app.

The app must be device-assignable and revocable in Apple Business
Manager or Apple School Manager, and Apple must list the device's platform for
it: iOS for an iPhone or iPad, macOS for a Mac. An iPhone or iPad app that Apple
lists only for iOS gets no licence on a Mac.

On each catalogue refresh the server looks up the app's bundle identifier with
Apple and waits for a confirmed licence before installation. On a personal
iPhone or iPad under User Enrollment, BrewMDM sends Required apps with the
InstallApplication command. Optional catalogue offers are not published to
devices under User Enrollment. For Device Enrollment:

- **Required** installs automatically on an eligible device. The server uses
  an `app.managed` declaration when the device supports it, and otherwise
  uses the InstallApplication command. Required wins if both modes apply.
- **Optional** publishes an `app.managed` declaration for a user to install
  from Apple's system view. The server does not send InstallApplication as a
  fallback. On iPhone and iPad, [set up the management app](#configure-the-management-app-on-iphone-and-ipad)
  before offering apps.

### Automatic updates

Each assigned group, and each direct device assignment, has an **Automatic
updates** choice. It is **Always on** unless you change it.

| Choice                              | What the device does              |
| ----------------------------------- | --------------------------------- |
| Always on                           | Updates the app by itself         |
| Use the device's App Store settings | Follows the setting on the device |
| Always off                          | Never updates the app by itself   |

BrewMDM sends the choice with an app's `app.managed` declaration to iOS, iPadOS,
macOS and visionOS 26 or later. Earlier releases, and apps installed by command,
get no automatic update choice.

An app that a device already has gets a changed choice too. BrewMDM revises the
app's declaration during regular maintenance, a batch of devices at a time, and
leaves an app that already has the right setting alone.

**A device may then install the app again, and the app may lose the data it keeps
there.** Apple does not say whether that data stays. The console shows how many
devices a change reaches before you save it. A device can also get another choice
when its groups change, without that question.

If more than one assignment covers an app on a device, a direct assignment
decides. Otherwise **Always on** wins over the App Store settings, and those win
over **Always off**.

An update can take more than a day. The device checks about once every 24 hours,
then waits for a good time to install. An iPhone or iPad updates an app while it
is locked, so a wall display that never locks may update late or not at all. On a
Mac, the person is asked to quit the app if needed.

The assignment's device list and the device's own **Apps and Books installs**
panel show the version the device last reported, and whether an update is
available, waiting for the person, in progress or failed. A device that has
accepted the declaration has not necessarily updated the app. If you write your
own declaration, check [how a version pin affects updates](#author-a-managed-app-declaration).

### Optional apps and the management app

On an eligible iPhone or iPad, use a managed build of BrewMDM that includes
**Search apps** to find an offer by name.

1. In **Software > Catalogue**, assign the app you want to offer as **Optional** to a
   [group containing the eligible device](#assign-to-groups). Check that the
   device has a confirmed licence for that app, separately from its licence
   for the management app.
2. On the device, open **Apps** in BrewMDM and search by app name. Use Apple's
   button in the app's row to install it or let the organisation manage an
   existing copy, if the device offers that choice. The same row shows progress
   and lets you request an available update.
3. In the device record, open **Configuration > Reported facts**
   and select the device channel where offered. In **Typed device facts > Managed applications**,
   match the declaration identifier in `app.managed.list`. An `optional` report
   is not an install. Check for `managed` and the reported version, and read the
   update state separately.

When a device has an Optional assignment, its **Apps and Books installs** panel
shows whether the management app named in **Settings** under **Management app**
is reported as installed and managed. The asset's device evidence counts and
links to targeted iPhones and iPads without that confirmation. An Optional
assignment is not refused for a missing report. Check the bundle ID in Settings
and assign the management app as **Required**. Check each Optional app's licence
and delivery status separately. The report cannot confirm the app's entitlement
or that a person saw the offer.

Under **Managed app configuration and credentials**, select a group and choose
whether to keep, assign or clear coverage for the app's Library configuration.
Use **App configurations** to prepare the app's Library configuration first.
Enter an Apple XML plist or a dictionary beginning with `<dict>`. Values are
write-only. In the configuration's target views, use **Assignments** to see
coverage, **Delivery status** to check publication, and **Choose a group** or
**Choose a device** to change coverage.
Removing the app assignment does not clear that coverage. To clear it, save the
clear choice before removing the group. Other coverage still applies.

For credential references, use the identifiers supplied by the app developer
and choose existing Library credential assets that already cover the devices.
Eligible devices receive references in the managed app declaration, not
credential values. The devices fetch the assets separately through their
assigned declarations. Credential references have no Settings fallback, and
BrewMDM does not fall back to Settings for the Library configuration of a
declaratively managed app. Saving these choices does not confirm delivery or
installation. Use **Add a credential asset** to open the raw declaration builder.

On a Mac, an Optional app also appears in **Software > Catalogue** in the
companion, and a person can ask for it there. The assignment is the approval, so
no one decides the request. BrewMDM then treats the app as Required on that Mac
only, assigns the licence if the assignment allocates licences, and installs it.
A request is held while App Auto-Patch updates the same app on that Mac. To see
who asked and what happened, look under **App Store requests** in **Software >
Requests** or on the device's page. Taking the app away from the group ends a
request that is still open.

The assignment's device list distinguishes a command acknowledgement from
`app.managed.list` evidence. An optional report does not confirm installation;
the device can also report that it is waiting for the person to allow management
of an existing app. Once the app is reported as managed, the list shows it as
installed and shows any update state separately. An update failure is not an
install failure. A device that already has another declaration for the same
app waits until that declaration is removed. Re-enrolment can send a required
install command again for the new device authentication generation.

An optional offer needs iOS or iPadOS 17.2 or later, because Apple shows
optional apps only from that release. BrewMDM does not publish the offer to an
iPhone or iPad on an earlier release. The device's row says "Optional apps need
iOS 17.2 or later", and the assignment's device list counts the devices held
back. When the device reports 17.2 or later, BrewMDM evaluates the assignment
again. The other delivery conditions must also be met before it publishes the
offer. A required assignment is not held back by this version requirement.

### Author a managed app declaration

In **Software > Catalogue**, choose **Add a managed app** to write the declaration
instead of using a catalogue assignment. For either `AppStoreID` or `BundleID`,
set `InstallBehavior.License.Assignment` to `Device` or `User` to match the
licence already assigned through Apps and Books. This field does not allocate a
licence and is required even without a version pin. If an older declaration is
missing it, edit the declaration in place before assigning it again.

`ManifestURL` does not need a Store licence. `InstallBehavior.Version` pins a
Store app version and takes precedence over automatic updates. Withdrawing a
managed Store or manifest app declaration removes the app and can delete its
local data. Check whether anyone needs to keep that data before withdrawing it.

### Withdraw a group assignment

When you withdraw an assignment, a device leaves its groups or an enrolment
ends, BrewMDM releases a licence it allocated only if no remaining assignment
needs it. A shared user licence stays assigned while another enrolled device
on the same account still needs the app. Other licences stay assigned.

On withdrawal, an app sent as a command stays installed unless the assignment has
**Remove when unassigned** on. This is off for new assignments. Turning it
on can delete local app data without another prompt when a group rule
stops matching. To keep a command-installed app, clear the option and
save before removing the group.

With Device Enrollment, **Remove when management is removed** applies to future
install commands only. Every assignment covering the device must opt in. With
User Enrollment, Apple always removes managed apps when enrolment ends.

An app sent as a declaration
loses its declaration, and Apple removes a declaratively managed app when its
declaration is removed. That is also how you remove such an app: uninstalling
from **Software > Catalogue** refuses while an assignment of the app covers the device,
and names the group to change. An assignment, declaration or licence change for a
different app does not block an uninstall once Apple has confirmed that app's
bundle identifier. The licence count is per device or Managed Apple Account.
A licence Apple confirms as assigned is still not an installation observation.
Do not use the licence count as a device inventory count.

### Uninstall a managed app

**Removing the app can delete its local data. Reinstalling the app does not
restore that data.** Check whether anyone needs to keep it before you confirm.

An Owner or Admin with `device.destructive` can request a separate uninstall.
This leaves assignments and licences in place. A Required or Optional
assignment can block the uninstall.

1. In **Software > Catalogue**, choose **Uninstall managed app** and enter the
   **App bundle identifier**.
2. For **One device**, enter its **MDM enrolment ID**. For **Device group**,
   select the group or enter its ID if the picker is unavailable.
3. Choose **Review devices**. For a group, expand **Reviewed enrolments**
   and check the list before choosing **Request uninstall**.
4. Read **Managed app removal results**. BrewMDM first asks each device
   whether it manages the app. A pending check does not mean the app is gone.

For a signed package, use its [uninstall script](#managed-signed-macos-packages) instead.

### Renew an Apps and Books token

Download a fresh content token for the same location in Apple Business Manager
or Apple School Manager. As an Owner, go to **Settings > Setup > Apps and Books** and
choose **Renew token** on that location. Confirm in your current session if
asked. Do not register the location again: renewal keeps its assignments and
licence history. If the first catalogue refresh cannot reach Apple, the server
keeps the last observation and tries again on its normal schedule.
