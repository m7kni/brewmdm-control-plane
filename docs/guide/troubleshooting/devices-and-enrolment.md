---
kind: guide
reader: operator
---

# Devices and enrolment

## A Linux machine has not reported

Check **Devices > All devices** for the host name and Linux platform. On the machine, run `sudo brewmdm status` to check the stored enrolment and `sudo systemctl status brewmdm-report.service` to check inventory reporting. A used token can mean that enrolment succeeded even if the first report failed. Check that Homebrew is installed before you retry. See [Linux enrolment and recovery](../getting-started/index.md#enrol-a-linux-machine).

## An enrolment download failed

For an invitation, open the original link in Safari. Check **Enrolment links**
for revocation, expiry and downloads. An unused profile still counts towards
the limit. For a sign-in refusal, check the account and directory groups under
[Enrolment page](../apple-mdm-onboarding/index.md#let-people-enrol-their-own-mac).
The Mac page offers one profile per sign-in. Sign out and back in for a fresh one.

## An ACME profile fails to install

Check [hardware and attestation requirements](../../mdm-enrolment-profile.md#acme-device-attestation).
Verify the device can reach the directory and the other paths under
`/mdm/v1/acme/` on the device origin. The service certificate directory
under `/mdm/v1/service-ca/acme/` serves a different purpose. For a
`rateLimited` response, wait for the interval in `Retry-After` before retrying.

## A Mac was approved but is not enrolled

Approval is an Owner decision, not proof that the agent finished enrolment. Check the device lifecycle after the agent completes the exchange. If approval itself failed, start with [Access and API calls](access-and-api-calls.md). For the distinction between a claim and an enrolled device, see [Enrol and approve a device](../../local-control-plane.md#3-enrol-and-approve-a-device). Do not recreate the agent's signed requests by hand.

## A revoked Mac will not rejoin

Revocation ends the old device authority. A returning Mac needs a new enrolment, not an edit to its old key, session or device records. See [recovery boundaries](../../local-control-plane.md#7-recovery-and-pre-v1-boundaries).

## A device appears offline

Start with **Last seen** on the relevant device record. It shows recorded contact, not a live
connection. For the agent, **Liveness** tells you whether recorded activity is recent enough under
the current policy. Stale activity does not tell you why no newer contact was recorded. Recent
activity does not prove the device is still connected. Read agent and Apple MDM contact separately:
a check-in on one does not show that the other is working.

If you can check the device locally, confirm it is awake and has network access, then look for
newer contact on the same management path. Treat displayed inventory as last known until the device
reports it again. A newer check-in alone does not refresh inventory.

## Automated Device Enrolment did not complete

In **Devices > Add a device**, follow the **Automated** link under the automated enrolment
method. Open the device by serial number. On **Overview**, compare **Last ADE refusal** with
the current enrolment state. A recorded refusal describes an earlier attempt, not necessarily
the device's current state. Keep the stage, code and time for support. **None recorded** in
the list does not prove that enrolment succeeded.

- `bridge-expired`: BrewMDM treated its enrolment reservation as expired. Check the device's
  current ADE enrolment state for newer activity before taking action. This code does not mean
  that Apple's Setup Assistant expired or that another attempt will succeed.
- `assignment-platform-mismatch`: check the device platform against the selected ADE profile.
  For example, check that a Mac is assigned a macOS profile and that an iPhone or iPad is
  assigned a profile for iOS or iPadOS.
- `sign-in-required`: this code can appear in support diagnostics, not in **Last ADE refusal**.
  Check whether the intended ADE profile requires sign-in and whether the user completed the
  configured Setup Assistant sign-in flow. The code alone does not establish what happened
  during sign-in. Check the [Setup Assistant callback](../self-hosting/identity-provider.md#register-one-application-per-environment).
  If the sign-in start returns 429, wait for `Retry-After` before starting again.

## A device in a migration wave is waiting or failed

Open the wave and read the device's reason. **What to do** beside it opens the matching entry in
[What to do about a device that has not moved](../apple-mdm-onboarding/moving-from-another-mdm.md#what-to-do-about-a-device-that-has-not-moved).
That section covers every reason that a wave can show.

## An Apple MDM command is still waiting

Open the device's Apple MDM enrolment record. On **Overview**, compare **APNs provider outcome**
with **Device contact after acceptance**. **Accepted** means Apple accepted the wake request,
not that the device received it. **No** means BrewMDM has not recorded MDM contact later than
that acceptance. **Yes** shows later contact, not that the push caused it or that this command ran.
If you see **Certificate alarm**, check the [Apple push certificate](../apple-mdm-onboarding/index.md#set-up-apple-push)
before sending more work. **Not observed** is not a rejection.

Then open **Activity > MDM commands** on the same record and use **Refresh commands**. Use
**View queued command** from the action receipt when available, so you check the original
request rather than a newer command of the same type. **Sent** means BrewMDM offered it to the
device. **Deferred (NotNow)** means the device replied but was not ready to run it. The request
is still queued for a later poll while it remains eligible, so wait for it rather than submitting
a duplicate. **Expired** means BrewMDM stopped offering the command, not that the device reported
a failure. Check the device's current state before deciding whether to request it again.

## Inventory or compliance looks missing after an operation

Read the terminal outcome for that device, then read [inventory and compliance](../../local-control-plane.md#6-observe-devices-and-compliance) separately. An offer or acknowledgement does not establish an installed state, and a terminal operation does not stand in for a fresh device observation.

New install-candidate licence evidence is refused with HTTP 400 if its collection time is more than 300 seconds ahead of the database clock. Check and synchronise the device and database clocks before sending a new report. See the [retention policy](../../retention-policy.md) for how much policy evidence is kept.
