---
description: Move Macs, iPhones and iPads to BrewMDM from another device management service, with or without Apple's managed migration, and what each device keeps.
kind: guide
reader: operator
---

# Move devices to BrewMDM from another MDM

This page covers moving Macs, iPhones and iPads that another device management
service manages today. It follows the order of the work: check what can move
without an erase, set BrewMDM up beside the old service, rebuild your
configuration, run a pilot, then move the rest. Apple's own guides are
[Plan your device management migration](https://support.apple.com/en-gb/guide/deployment/depa5bf97586/web)
and [Migrate managed devices to another device management service](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web).

## Check what can move without an erase

Apple Business can move a device from one service to another without erasing
it. Apple calls this a managed migration. Apple's
[requirements](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web) and
[developer documentation](https://developer.apple.com/documentation/devicemanagement/migrating-managed-devices) set these limits.

| Device | Moves by managed migration when |
| --- | --- |
| Any | It runs iOS 26, iPadOS 26 or macOS 26, or later. Your organisation owns it and it is registered in Apple Business, not released. |
| Any | A device added with Apple Configurator is past its 30-day provisional period. |
| iPhone and iPad | The service that Automated Device Enrolment (ADE) assigned still manages it. A device that left that service and enrolled again cannot use the migration flow. |
| Mac | Any service manages it, including a Mac that left its ADE service and enrolled again by profile. |
| Any device whose current ADE profile sets it up as a Shared iPad or for Return to Service | Never. |

Apple does not support migration to or from the device management service
built into Apple Business. A device outside these limits moves by removing the
old enrolment and enrolling again. See
[devices that cannot use managed migration](#devices-that-cannot-use-managed-migration).

### What BrewMDM does not do

- It does not connect to the old service or copy anything from it.
- It does not schedule anything by itself. A
  [migration wave](#plan-the-move-in-waves) moves only when you
  [ask Apple to schedule it](#schedule-a-wave), and a request that fails is
  never sent again automatically.
- It does not remove the old service's enrolment from a device that cannot use
  managed migration, and it does not remind that device's user to act.
- It does not apply a new Activation Lock unless you ask for one. To lock each
  iPhone and iPad to your organisation as it arrives, turn on
  `mdm.ade.activationLock` in Settings before you schedule the move. It covers
  every automated enrolment, not only migrations. With it off, or if a device's
  record shows that the lock was not made, you can enable organisation-linked
  Activation Lock from the record after the device has arrived. Macs are not
  locked at enrolment.
- It does not check the apps' own data. The console shows whether a moved device
  was released with its setup complete, but you still need to
  [check each device](#run-a-pilot).

## What a device keeps and loses

The table covers a managed migration. The last column says where each
statement comes from: a device moved to BrewMDM, or Apple's documentation
alone.

| Item | What happens | Basis |
| --- | --- | --- |
| User data | Kept. The device is not erased. This does not cover the data in managed apps. | Shown on an iPhone moved to BrewMDM with nothing assigned |
| Supervision | Kept. | Shown on an iPhone moved to BrewMDM with nothing assigned |
| The old service's profiles, settings and certificates, including Wi-Fi | Removed when the device leaves the old service. A device left with no network shows a Wi-Fi picker. | [Apple's documentation](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web) |
| Managed apps on iPhone and iPad | Kept with their data only if BrewMDM installs them again before it releases the device from Setup Assistant. Any other managed app is removed when the move completes. Each kept App Store app needs a licence in your Apps and Books location. | [Apple's documentation](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web) |
| FileVault recovery key | The old key stays on the Mac until the new service installs its own FileVault escrow configuration. The Mac then creates a new key, using the bootstrap token. | [Apple's documentation](https://developer.apple.com/documentation/devicemanagement/migrating-managed-devices) |
| Activation Lock | The old service's lock is removed and its bypass codes stop working. If the migration fails, Apple Business locks the device and a user with permission in Apple Business can unlock it. | [Apple's documentation](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web) |
| Recovery Lock | The Mac removes the password when it leaves the old service. Set a new one after the move. | [Apple's documentation](https://developer.apple.com/documentation/devicemanagement/set-recovery-lock-command) |
| Local administrator passwords | Apple's migration pages do not cover them. BrewMDM does not receive the ones the old service held. | Not stated by Apple |

!!! warning "Managed apps and their data can be removed"
    On an iPhone or iPad, a managed app that BrewMDM has not installed again by
    the end of the move is removed with its data. Assign every app you want to
    keep, and license it, before you schedule a device.

## Set BrewMDM up beside the old service

Leave the old service working until the last device has left it.

1. [Set up Apple push](index.md#set-up-apple-push) for BrewMDM with its own
   push certificate. Reusing the old service's certificate does not move its
   devices: each enrolment fixes the server address and push topic, and a
   device [rejects a change to either](https://developer.apple.com/documentation/devicemanagement/mdm).
   Keep the old certificate valid until the last device has left, because the
   old service reaches its devices through the
   [Apple Push Notification service](https://support.apple.com/en-gb/guide/deployment/dep2de55389a/web).
2. In Apple Business, add BrewMDM as a device management service and
   [activate its ADE token](index.md#automated-device-enrolment-what-the-console-can-do).
   Do not change the default device assignment in Apple Business yet. New
   purchases keep going to the old service until you are ready.
3. If you use Apps and Books, plan the content token. Apple's order is to
   remove the token from the old service, then upload a new one to the new
   service, and to set no migration deadline longer than 30 days when apps
   purchased in volume are involved. See Apple's
   [volume-purchased apps](https://support.apple.com/en-gb/guide/deployment/dep4acb2aa44/web) section and
   [Apps and Books setup](../self-hosting/apple.md#apps-and-books-optional).

## Rebuild your configuration

Nothing is copied from the old service. Recreate what your devices need in
BrewMDM and assign it before any device moves.

- Start with Wi-Fi. The old Wi-Fi profile goes when the device leaves, and a
  device with no network cannot finish the move without help from its user.
- Assign the managed apps that iPhones and iPads must keep.
- If you escrow FileVault recovery keys, assign that configuration so that it
  installs while the Mac waits in Setup Assistant.
- Recreate restrictions, certificates, OS update settings and single sign-on.

To give a pilot, or a later batch, its configuration before its devices arrive,
assign it to a rule-based group that uses the **Migration wave** fact. A device
matches when its serial number is on the wave's list, also after the wave is
closed.

!!! warning "Secrets need an enrolment you can trust"
    A Mac enrolled by hand reports its own serial number. In any group that
    delivers secrets, combine **Migration wave** with **Enrolled through Automated Device Enrolment**.

See [Apple profiles, declarations and OS updates](../apple-configuration/index.md)
and [Choose a software delivery path](../software-delivery/index.md).

## Save what will not carry over

Before the first device moves, export or record from the old service anything
you may still need: FileVault recovery keys, Activation Lock bypass codes,
Recovery Lock passwords and local administrator passwords. The old bypass codes
stop working after the move, so clear a lock you do not want to keep while the
old service can still do it. Turn off any automation in the old service that
erases or locks a device when it stops checking in.

## Prepare the enrolment profile and the hold

Apple starts the move on a device only after the new service has assigned it an
ADE profile, and that profile must hold the device in Setup Assistant.

1. On **Devices > Add devices > Automated**, create an enrolment profile for
   each platform. Answer **Yes** to **Does Setup Assistant wait for the first
   settings?**. The profile list then shows **Waits for settings**.
2. Use **Make default** to make it the platform default, or **Assign profile**
   for chosen devices.

While a moved device waits, BrewMDM installs what you assigned to it. It
releases the device when that is in place, or when the
**Managed migration hold (minutes)** setting runs out. The default is 15
minutes and the range is 1 to 120. A release at the limit does not confirm
that apps or their data were kept. The device's enrolment record shows the
outcome as **Setup at release**: **Still held in Setup Assistant**,
**Complete**, or **Incomplete, the hold limit was reached**. See
[what BrewMDM waits for](index.md#release-from-setup-assistant-during-a-managed-move).

A device that is new to BrewMDM belongs only to rule-based groups when it
arrives. BrewMDM evaluates your group rules for it before it decides, so
configuration assigned to a rule-based group counts towards the hold. You
cannot add the device to a group by hand before it arrives, so use a rule,
such as one on the serial number, for a pilot. If a Mac already runs the
BrewMDM agent, check after the move that it received what its groups assign.

## Plan the move in waves

A migration wave is a named list of serial numbers that you plan to move
together. Making one moves nothing, and a serial number in a wave gives a
device no right to enrol. A device can be in one open wave at a time.

1. In **Devices > Add devices > Move from another MDM**, choose
   **New wave**. Give it a name, and a planned deadline if you want one. The
   planned deadline is a note for you and is not sent to Apple.
2. Open the wave and select **Add devices**. Paste serial numbers one a line,
   with an optional comma and note, or choose a CSV or text file. If your
   [Apple Business API account](../self-hosting/apple.md#apple-business-api-account)
   is connected, you can pick from the synced Apple Business list instead. The
   result shows what became of each line.
3. Read **Readiness**. It checks the Apple Business connection, the ADE token,
   the push certificate, the enrolment profile for each kind of device in the
   wave, and Apps and Books. A blocker, such as an expired push certificate,
   stops devices moving. A warning does not.

For devices that Apple already assigns to BrewMDM, you can also select them on
the **Automated** list and choose **Add to migration wave**.

The wave counts devices as **Waiting**, **Moved** or **Failed** and gives a
reason for each. **What to do** beside a reason opens
[its entry on this page](#what-to-do-about-a-device-that-has-not-moved). You can
filter by state and reason, and **Export CSV** saves the devices shown. The
status comes from what BrewMDM and Apple last reported, so it can lag behind
Apple.

**All devices** adds up the waiting, moved and failed devices of every open wave.
To be told instead, subscribe a destination in **Settings > All settings > Notifications** to
**Devices failed in a migration wave** and **Migration wave has no waiting
devices**. A new subscription covers what happens from then on.

**Close wave** when you have finished. A closed wave stays readable under
**Closed waves**, cannot be opened again, and frees its serial numbers for
another wave.

## Schedule the move in Apple Business

Apple's steps are in
[Migrate devices to a new management service in Apple Business](https://support.apple.com/guide/business/migrate-devices-to-a-new-management-service-axm3a49a769d/web).
In short: in **Devices > All devices**, select the devices, choose
**Assign Device Management**, select BrewMDM, select **Add Deadline** and set
the deadline. Apple Business accepts a deadline more than a day and less than
90 days away. Keep it within 30 days when apps purchased in volume are
involved. If **Add Deadline** is missing, the device does not meet the
requirements.

To change the deadline or cancel, select the device in Apple Business and
choose **Change Deadline**. A migration can be cancelled only before it starts
on the device. The device then stays with the old service and its prompts stop.

If your instance has an
[Apple Business API account](../self-hosting/apple.md#apple-business-api-account)
connected, you can do the same from BrewMDM, for a whole wave or for one
device. You need the permission to manage Automated Device Enrolment
(`mdm.ade.manage`). Moving a deadline earlier can remove the user's option to
defer.

### Schedule a wave

Open the [wave](#plan-the-move-in-waves) and, under **Apple Business**, choose
**Schedule migration**, **Change deadline** or **Cancel migration**. The
confirmation shows how many devices are ready, the Apple Business service they
move to and the deadline. The deadline must be at least 24 hours and at most
90 days away. A blocker in **Readiness** stops you scheduling, but not
changing a deadline or cancelling.

BrewMDM asks Apple in batches of up to 100 devices and stops at the first batch
that Apple refuses or whose outcome is unknown. It then says how many devices
Apple accepted, how many it did not ask about, and why it left any out. When
an outcome is unknown, check Apple Business before you try again.

Apple's acceptance is not the end of the change. BrewMDM reads devices back
from Apple every hour, up to 50 each time and the devices of open waves first,
so a large wave can take several hours to show its new deadlines. A device you
have asked about is left out of further requests until it has been read again.

### Schedule one device

On **Devices > Add devices > Automated**, use **Find Apple Business device**,
enter the serial number, then **Schedule migration**, **Change deadline** or
**Cancel migration**.

### What the user sees

After the deadline is set, the device asks its user to confirm the move. The
prompt returns daily, then hourly in the last 24 hours, then at 60, 30, 10 and
1 minutes before the deadline. At the deadline an iPhone or iPad restarts into
the move, and a Mac shows a full-screen prompt that cannot be dismissed.

On a Mac with a managed local user, only that user can start the move, and
only while signed in. The deadline does not force the move while that user is
signed out. On a Mac with no managed local user, any user can start it.
[Apple's rules for Macs with several users](https://developer.apple.com/documentation/devicemanagement/migrating-managed-devices)
do not say whether a standard user can finish the move without an
administrator's password, so include a standard user in your pilot.

## Run a pilot

Move three to five devices of each kind first, with the full configuration.

1. [Make a wave](#plan-the-move-in-waves) for the pilot and add its serial
   numbers.
2. Assign the configuration to a rule-based group that uses the **Migration
   wave** fact with this wave. The group is then right before the devices
   arrive. If the group delivers secrets, also require **Enrolled through
   Automated Device Enrolment**, because a Mac enrolled by hand reports its own
   serial number.
3. Clear every blocker in the wave's **Readiness**.
4. [Schedule the wave](#schedule-a-wave) with **Schedule migration** and a
   deadline a few days out. Use **Change deadline** if the users need longer,
   or **Cancel migration** to stop before the move starts on a device.
5. Ask each user to accept the prompt.

Then check each device:

- The **Automated** list shows its **Migration deadline** before the move.
- In its wave, the device is **Moved** with the reason **Moved by managed
  migration** and the note **Setup complete**. If the note says the hold limit
  was reached, check its apps and profiles first.
- After the move it has an MDM enrolment in **All devices**. It is also listed
  under **MDM-only enrolments** unless it is linked to a BrewMDM agent. An
  [**ADE pending** row is only an assignment](index.md#automated-device-enrolment-what-the-console-can-do).
- Its profiles are installed and its apps are present.
- On a Mac, the FileVault recovery key is escrowed to BrewMDM.

## Move the rest

Split the remaining devices into [waves](#plan-the-move-in-waves) small enough
for your help desk. Add each wave to the group rules that the pilot used, clear
its **Readiness** blockers, and give it its own deadline with
[**Schedule migration**](#schedule-a-wave) or in Apple Business. Look at the
failed devices and [what to do about each one](#what-to-do-about-a-device-that-has-not-moved),
then check the wave as you checked the pilot before you start the next one.

## What to do about a device that has not moved

Each heading matches a reason that a wave shows for a **Failed** or **Waiting**
device. BrewMDM works the reason out again whenever you open the wave, so it
changes by itself once the cause is gone.

### Two or more enrolments report this serial number

Failed. BrewMDM cannot tell which enrolment is the real one. In **All devices**,
search for the serial number and compare when each enrolment last made contact.
Use **Retire** on the one that is out of date. If both are active, two
devices report the same serial number, so find out why before you retire either.

### Apple reports that the migration failed

Failed. Look at the device in Apple Business. If Apple Business has locked it,
someone with permission there can unlock it. Check that the device meets
[the limits](#check-what-can-move-without-an-erase), then schedule it again, or
[move it by hand](#devices-that-cannot-use-managed-migration).

### BrewMDM refused the enrolment

Failed. The device asked to enrol and BrewMDM said no. The wave shows the step and
the cause.

- **minimum os update required**: update the device, then have its user try again.
- A cause that starts with **platform sso**: the sign-in during setup did not
  finish. Have the user start the enrolment again.
- Any other cause: see
  [Automated Device Enrolment did not complete](../troubleshooting/devices-and-enrolment.md#automated-device-enrolment-did-not-complete)
  and have the user try once more. If the same cause returns, keep the step, the
  cause and the time for support.

### Apple refused the last request

Failed. Apple did not accept your last schedule, change or cancel request, and
nothing changed. The wave shows Apple's answer. Correct the cause, wait until
**Read from Apple** is later than the request, then send it again.

### The last request has no known outcome

Failed. BrewMDM sent a request and does not know whether Apple accepted it. Look at
the device in Apple Business before you do anything else. If the change is there,
wait for the next read from Apple. If it is not, send the request again after that
read. BrewMDM does not send it again by itself.

### Apple did not accept the enrolment profile

Failed. Apple refused to assign the ADE profile, so the device cannot start to move.
Check in Apple Business that the device is still in your organisation and assigned
to BrewMDM. Then on **Devices > Add devices > Automated**, use **Assign profile** for
the device again.

### The deadline passed

Failed. The device is usually just switched off or offline. It continues when it is
next used, so ask its user to turn it on and connect it to a network. On a Mac with
a managed local user, that user must sign in. If more time helps, use **Change
deadline**.

### Not yet read from Apple Business

Waiting. BrewMDM has no current answer from Apple about the device. Open
**Readiness** and check that Apple Business is connected. If it is, wait for the
next hourly read. Without an
[Apple Business API account](../self-hosting/apple.md#apple-business-api-account),
schedule the device in Apple Business; it still becomes **Moved** when it enrols.

### Not in Apple Business

Waiting. The latest complete list from Apple Business does not have this serial
number. Check it for a typing mistake. If your organisation owns the device, ask the
seller to add it to Apple Business. Otherwise
[enrol it by hand](#devices-that-cannot-use-managed-migration).

### Migrating now

Waiting. The move has started on the device. Leave it switched on and connected. If it
stays here for more than a day, look at the device itself: it may be waiting in
Setup Assistant for its user.

### Migration scheduled

Waiting. Nothing is wrong. Ask the user to accept the prompt, or wait for the
deadline.

### Assigned here without an enrolment profile

Waiting. Apple assigns the device to BrewMDM but it has no ADE profile, so it cannot
enrol. [Prepare a profile](#prepare-the-enrolment-profile-and-the-hold), then use
**Assign profile** for the device, or **Make default** for its platform.

### Assigned here, not enrolled yet

Waiting. Apple assigns the device to BrewMDM and has no migration deadline for it. A
new or erased device enrols the next time it goes through Setup Assistant. A device
still in use with the old service needs a deadline: set one in Apple Business with
**Add Deadline**, or erase the device when its data is safe.

### Not eligible for managed migration

Waiting. Apple says that the device cannot move without an erase. Compare it with
[the limits](#check-what-can-move-without-an-erase). A system update can be enough.
Otherwise
[enrol it by hand](#devices-that-cannot-use-managed-migration), or erase it and let
it enrol through ADE.

### Ready to schedule

Waiting. Nothing has been asked of Apple yet. Use
[**Schedule migration**](#schedule-a-wave) when the wave is ready.

## Devices that cannot use managed migration

A device has one enrolment at a time. When the old enrolment is removed, its
profiles, settings and managed apps are
[removed with it](https://support.apple.com/en-gb/guide/deployment/depc0aadd3fe/web).
A profile that ADE made non-removable
[cannot be removed by the user](https://support.apple.com/en-gb/guide/deployment/dep73069dd57/web):
the old service must remove it, or the device must be erased.

| Device | What the user does | How BrewMDM confirms it |
| --- | --- | --- |
| Mac on macOS 26 or later, registered in Apple Business, enrolled by profile | Nothing different. It moves by managed migration like other Macs. | An MDM enrolment in **All devices** |
| Any other Mac | The old service removes its management, or the user removes the profile where that is allowed. The user then opens [the Mac enrolment page](index.md#let-people-enrol-their-own-mac), or a link you create with **More actions > Manage enrolment links** in **All devices**, and installs the profile in **System Settings > General > Device Management**. | The enrolment page shows **Mac enrolment confirmed** after **Check enrolment status**. With a link, look for an MDM enrolment in **All devices**. |
| iPhone or iPad outside the limits | The old service removes its management, which removes its managed apps and their data. The user installs a manual MDM profile, or one from an enrolment link, in **Settings**. A device that must stay supervised is erased and enrols through ADE. | An MDM enrolment in **All devices** |
| Personal device using account-driven enrolment | After the account domain's discovery points to BrewMDM, the user removes the work account in the device's settings and signs in again. Changing discovery moves a whole device family at once. See [account-driven enrolment](index.md#account-driven-enrolment). | An MDM enrolment in **All devices** |

Adding a Mac that is already set up to Apple Business with Apple Configurator
[needs an erase first](https://support.apple.com/en-gb/guide/business/axm200a54d59/web),
so it is not a way to avoid one.

## Finish

1. Confirm that every device has an MDM enrolment in BrewMDM and that none is
   left in the old service. Close each wave.
2. Change the default device assignment in Apple Business to BrewMDM.
3. Rotate what you saved from the old service, then delete the copies.
4. Remove the old service from Apple Business. Let its push certificate and
   tokens lapse only after the last device has left it.
