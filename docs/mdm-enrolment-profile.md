---
kind: reference
reader: operator
---

# MDM enrolment profile and identity decisions

This document records the immutable choices for the MDM enrolment profile. It deliberately does
not contain a push topic, a signing key, or a profile that could be delivered to
a device.

## Profile fields

The device contacts the MDM device origin for check-in, commands and identity issuance.

- Check-in: `/mdm/v1/checkin`
- Server: `/mdm/v1/connect`
- SCEP at `/mdm/v1/scep` or the ACME directory at `/mdm/v1/acme/directory`

The MDM payload enables `SignMessage` and sets `CheckOutWhenRemoved` to true.
The profile embeds an identity payload, and the MDM payload refers to its UUID
as `IdentityCertificateUUID`. The default SCEP payload sets `KeyIsExtractable`
to false (Apple's default is true), so the device identity key cannot be exported
from the keychain.

`AccessRights` is 8191 for a standard device profile. User Enrolment omits this field. The value is the complete v1 command and query set.
Apple does not allow it to widen after enrolment, so starting narrower would
turn a later v1 capability into a disruptive re-enrolment operation. This is a
conscious compatibility decision, not an inferred default.

New downloadable and automated iOS profiles advertise `com.apple.mdm.token`
for Apple Watch pairing. iPhone and iPad share the profile format. Only a
supervised iPhone with an assigned Watch configuration can request the
pairing token. Older profiles without this capability need a new enrolment
profile before pairing.

## Platforms

The downloadable profile is composed for macOS, iOS (iPhone and iPad), tvOS
(Apple TV) or visionOS (Apple Vision) and checked against
the pinned Apple key table for that platform. Only macOS profiles advertise
`com.apple.mdm.bootstraptoken` and `com.apple.mdm.per-user-connections`: the other
downloadable profiles have no user channel and advertise neither.

| Platform | Enrolment types Apple offers | What BrewMDM issues |
| --- | --- | --- |
| tvOS | Device Enrollment, Automated Device Enrollment | Downloadable profile |
| watchOS | Device Enrollment through a paired, supervised iPhone | Signed profile during pairing |
| visionOS | Device Enrollment, Automated Device Enrollment, account-driven Device and User Enrollment | Downloadable profile |

An Apple TV, Apple Watch or Apple Vision is classified by its hardware identifier,
so its declarations, status subscription and inventory follow its own platform.
A personally owned (User Enrollment) Apple Vision is never subscribed to its serial
number, UDID or software update items, and the scheduled app and passcode queries
do not run on it.

## Name the management app at account-driven enrolment

Enter the App Store ID of the BrewMDM app under Settings, Management app (`mdm.managementApp.appStoreId`): the number after `id` in the app's App
Store link. An account-driven enrolment of an iPhone or iPad, for Device
Enrollment and User Enrollment alike, then carries it as `RequiredAppIDForMDM`.
The device shows the app before it installs the profile, and an install command
for that app then proceeds without asking the person. The setting only names the
app: it does not install it, so deploy the app to devices separately, for example
as a required app. Leave the setting empty to leave the key out.

### On a personal iPhone or iPad

Under User Enrollment, Apple installs an App Store app only from a licence
assigned to the person. This applies to [other assigned apps](guide/software-delivery/index.md#who-gets-the-licence)
as well as the management app. To deploy the management app:

1. Enter its bundle identifier and App Store ID under Settings, Management app.
2. In the Apps and Books library, assign the app as **Required** to a group that
   holds the devices, with **Allocate licences for these groups** selected.

BrewMDM registers the enrolment's Managed Apple Account with your Apps and Books
location, waits for Apple to associate it, assigns the licence and installs the
app. The account is sent to Apple with an opaque identifier; no invitation is
sent. One person uses one licence per app at that location, however many devices
they enrol. BrewMDM releases a licence it allocated when no assignment needs it.

The app then signs itself in from its managed configuration, as it does on any
other iPhone or iPad. It shows only what Apple lets a personal device report, so
it has no serial number. BrewMDM does not send your own app configurations
to a personal device.

**Remove when unassigned** works as it does on any other iPhone or iPad. Apple
always removes the app when the person removes the enrolment, whether or not
**Remove when management is removed** is on.

The key never appears in an Automated Device Enrollment profile or in any macOS
profile, whatever the setting holds. A device keeps the ID it enrolled with: its
identity renewal replays the profile it enrolled with, because Apple refuses a
replacement that changes the key. Changing or clearing the setting reaches the
next new enrolment only.

## Enrol an Apple Watch

Use a managed, supervised iPhone with iOS 17 or later and an Apple Watch
with watchOS 10 or later. The Watch has its own device identity. A standalone
profile download cannot enrol it.

1. Set `EnrollmentProfileURL` in a `com.apple.configuration.watch.enrollment`
   declaration to `https://<device-host>/mdm/v1/watch/enrol`. Permit POST on
   this path. If you pin TLS trust, assign certificate assets to the same
   phone and list their identifiers in `AnchorCertificateAssetReferences`.
   The device host must serve a chain to one of those anchors.
2. Assign the declaration and a simple activation referencing it to the
   iPhone. Wait for it to apply before starting pairing.
3. **Unpairing erases the Watch.** If it is already paired, follow
   [Apple's unpairing instructions](https://support.apple.com/en-gb/111821)
   on the current phone. Pair it with the supervised iPhone and allow remote
   management when asked. Finish setup.
4. Look for the separate Apple Watch enrolment and its watchOS inventory
   and declaration status. Target Watch settings at that enrolment.

[Apple's deployment guide](https://support.apple.com/en-gb/guide/deployment/dep04f0c5414/web)
also explains what happens on removal. Unenrolling unpairs and erases the Watch.

## Platform SSO during Setup Assistant

Use this path for a Mac entering Automated Device Enrolment (ADE) whose synced
assignment matches a selected macOS ADE profile ID. Apple supports registration
in Setup Assistant from macOS 26. The Mac must also meet the [BrewMDM ADE macOS
floor](security/mdm-ingress-and-tls.md#check-in-and-connect-authentication) and
advertise `MDM_CAN_REQUEST_PSSO_CONFIG` in signed MachineInfo.

1. On the tenant-specific Microsoft Entra ID application BrewMDM already uses for
   sign-in, register the exact HTTPS redirect URI
   `https://<device-host>/mdm/v1/ade/psso/callback` on the dedicated MDM device
   origin, not the console origin.
2. Host a macOS configuration profile and a package manifest at HTTPS URLs that
   Setup Assistant can fetch without credentials. The profile needs an Extensible
   Single Sign-on payload (`com.apple.extensiblesso`) with
   `PlatformSSO.EnableRegistrationDuringSetup` set to `true`. For the Microsoft
   Enterprise SSO plug-in, use `Type` `Redirect`, `ExtensionIdentifier`
   `com.microsoft.CompanyPortalMac.ssoextension` and `TeamIdentifier` `UBF8T346G9`.
   The manifest must point to the signed Company Portal package that carries
   that extension, not the company portal website. BrewMDM supplies the URLs,
   not the profile or package.
3. As an Owner, open **Settings > All settings** and find **Platform SSO during
   Setup Assistant**. Save **Platform SSO: Entra tenant ID**, **Platform SSO: profile URL**
   and **Platform SSO: package manifest URL** first. Before adding **Platform SSO: ADE profile IDs**,
   verify that the deployed ingress, including any proxy or CDN, drops or redacts
   start-reference suffixes after `/mdm/v1/ade/psso/authenticate/`, callback query
   strings, and authentication material in headers and redirects. This includes
   cookies and the continuation bearer. BrewMDM's route telemetry redaction does
   not cover upstream access logs or traces. Leave the ADE profile ID list empty
   until this check passes. Then add the exact IDs from the synced ADE assignments.
   Exclude profiles that require the separate Setup Assistant web sign-in flow.

For Macs already enrolled, use **Platform SSO for enrolled Macs** in **All
settings**. Deliver the provider extension and the Platform SSO policy through
ordinary MDM package and configuration delivery. Do not erase or re-enrol these
Macs to use the Setup Assistant path.

## SCEP identity and renewal

The SCEP handler serves `GetCACaps`, `GetCACert` and `PKIOperation`.
The [built-in issuer](mdm-scep-bootstrap.md) signs by default.
You can also connect an [external SCEP issuer](guide/self-hosting/external-enrolment-ca.md).

The CA renewal window is 30 days. The handler refuses issuance after the CA has
entered that window, and issued device certificates never outlive the CA expiry
minus that window. Keep the issuing CA current so that device renewal can
extend the identity beyond its present expiry.

The server queues an in-place profile replacement before a device identity
expires. It starts inside the renewal window, 90 days before expiry unless an
Owner changes `mdm.enrolment.identityRenewalDays` (30 to 180 days) under
Settings > All settings > Features, MDM enrolment. A device that misses an offer gets another
the next day while the window lasts. A longer window also needs the issuing CA
to outlive it by the CA renewal window: the server does not queue a
replacement that could not extend the identity past the window.
The replacement keeps the issued MDM payload, top-level identifier and identity
protocol. It refreshes the identity using a one-time challenge bound to the
current channel. That challenge starts when the device receives the command,
not while the device is offline. Issuing a successor certificate does not
switch the channel: the successor has to Authenticate first.

If [your own SCEP CA](guide/self-hosting/external-enrolment-ca.md) issues identities, a renewal
uses the issuer that is active
when the device receives the profile. Devices move to a newly activated issuer,
to its new challenge, or back to the built-in CA at their next renewal, with no
re-enrolment. Two rules allow for a CA whose certificates run for less than the
renewal window. The server waits until half of an identity's life has passed,
and queues nothing while the lifetime the CA last gave could not extend the
identity. An identity from your CA renews only through a replacement profile:
BrewMDM refuses a SCEP renewal request signed with one. An attested identity
always renews at the built-in CA over ACME.

The outer mobileconfig signer is injected at composition. The vendor signing
key is not a control-plane key and is never packaged with the profile.

## ACME device attestation

BrewMDM runs the ACME issuer on your
MDM device origin. It uses your instance's MDM Device CA, so you need no
additional CA service or signing key. The issuer can record the exact certificate,
consume the profile challenge and update the enrolment in one database transaction.

Keep **Settings > All settings > Features > MDM enrolment > Device identity protocol**
(`mdm.enrolment.identityProtocol`) at `scep` for ordinary use. Setting it to
`acme` requires hardware attestation for new Automated Device Enrolment (ADE)
and profiles issued through **Manual MDM profile** or
`POST /api/v1/mdm/enrolment-profiles`. The built-in CA issues ACME
identities even when you have connected an external SCEP issuer.

The [Mac sign-in page and enrolment links](guide/apple-mdm-onboarding/index.md#send-an-enrolment-link)
still issue SCEP profiles. Account-driven enrolment and Apple Watch pairing
also use SCEP. If a device must attest its identity, choose an enrolment
method that uses the protocol setting.

The Apple `com.apple.security.acme` payload
sets `HardwareBound` and `Attest`; the operating system creates and keeps the
key. BrewMDM checks Apple's attestation and, for ADE, matches the attested
serial number to the assigned device. It does not retry over SCEP.

[Apple's attestation requirements](https://support.apple.com/guide/deployment/dep28afbde6a/web)
call for an Apple silicon Mac with macOS 14 or later, or eligible iPhone and iPad
hardware with iOS 16 or iPadOS 16.1 or later. The [BrewMDM ADE macOS floor](security/mdm-ingress-and-tls.md#check-in-and-connect-authentication)
also applies. An Intel Mac with a T2 chip can bind a key to hardware but cannot
attest that key through this payload. A VM does not qualify. Apple describes
[ACME as a modern alternative to SCEP](https://support.apple.com/guide/deployment/automated-certificate-management-depb95c66a07/web)
and still publishes [SCEP payload settings](https://support.apple.com/guide/deployment/scep-payload-settings-dep495a6d79/web),
with no removal date in those publications.

### Qualify on test hardware

1. On an isolated test instance with Apple MDM and ADE already set up, sync the
   assignment for an Apple Business Manager-registered Apple silicon Mac. Use a
   Mac already at Setup Assistant and on a network that can reach both the MDM
   device origin and Apple's attestation service. Verify that the device origin
   serves `/mdm/v1/acme/directory` before changing the setting.
2. Select `acme` and proceed through Remote Management in Setup Assistant. The
   Mac requests its signed profile at `/mdm/v1/ade/enroll`. Verify that the MDM
   payload points to the ACME identity payload, not a SCEP identity.
3. Match the certificate fingerprint in the `mdm.enrolment.acme-identity-issued`
   audit event (`mode: ade`) to the fresh Apple attestation receipt and the
   signer of the accepted `Authenticate` and device-channel `TokenUpdate`.
   Confirm the enrolment is active and completes a read-only MDM command.
   Record the release, hardware family, OS version and these outcomes. Keep
   device identifiers, challenge values, profile files, raw attestations and
   push tokens out of the evidence report. Issuance alone, a service certificate
   or a `DevicePropertiesAttestation` query does not prove MDM enrolment.

### Existing SCEP enrolments

Changing the setting does not migrate existing devices. Automatic renewal
keeps the current protocol. An Owner or their full-access agent can request
an in-place change to ACME for a downloaded over-the-air (OTA) device profile.
This follows [Apple's enrolment profile replacement rules](https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles).
It does not apply to ADE, User Enrollment or profiles without an issuance
receipt and matching renewal template.

In the console, go to **Devices > All devices > MDM-only enrolments**, open the record and
look under **Details** on the **Overview** tab. **Replace with ACME** is shown
only when the server reports an eligible identity and your Owner session holds
`identity.manage`. Nothing is sent until you choose **Queue ACME replacement**.
A queued request links to the command, not to proof of adoption. If the server
refuses a stale choice, review the refreshed details before making a new one.
If the queue result is unknown, retry within the same confirmation to reuse the
original request.

For API callers, check the enrolment detail for `identity.acmeReplacementRevision`.
If present, send `POST /api/v1/mdm/enrolment-identity-renewals` with an `Idempotency-Key`,
`enrolmentId`, `targetProtocol` set to `acme` and `expectedIdentity` set to that
revision. A stale choice or a renewal attempt within the last day returns 409.
Retry a lost response with the same key and body to recover the command ID.
The `mdm.enrolment.identity-replacement-requested` audit event records who
queued the change. A queued command does not prove installation.

The device receives an `InstallProfile` command with the original enrolment
identifier and MDM settings. Only the identity payload and its reference
change. The successor must extend the certificate lifetime, attest against
the enrolled serial number and Authenticate before the channel switches.
Later renewals of that attested identity use ACME, not the original SCEP payload.

To qualify the change on a test Mac already
managed with SCEP, verify that the replacement keeps the top-level
`PayloadIdentifier` and the same active enrolment, and that the new attested
signer completes a device-channel `TokenUpdate` and a read-only MDM command
without CheckOut or re-enrolment. Do not remove and reinstall the profile as a
substitute.

## Re-enrolment and channel binding

An enrolment profile can come from an Owner, the employee page, an enrolment
link or account-driven enrolment. When Authenticate names a UDID that already
has a device record, BrewMDM compares it with the UDID Apple attested, if any.
Apple can attest a provisioning UDID instead. If the two differ, the serial
number Apple attested must match the serial number already on the record.
The serial number in the current request cannot supply that match. This check
does not apply to a new device record.

After CheckOut, release or retirement, a self-service profile can return to the
same record when BrewMDM can verify the previous holder. Otherwise an Owner or
Admin must approve the return, including for a link without sign-in. A profile
issued directly by an Owner needs no separate approval.

Go to **Devices > All devices > MDM-only enrolments > Refused re-enrolments**. Choose **View
refusal details** and verify the device and request with the person enrolling
it. Choose **Approve re-enrolment**, confirm your sign-in if asked and choose
**Approve once**. Approval applies only to that request and that checkout or
retirement. The device must retry with the same identity before it expires.
Approval cannot end a hold or override Apple attestation.

A non-ADE Authenticate from a different profile lineage is refused,
and audited as `mdm.enrolment.rebind-refused`, while the asserted device
channel is held by a live (unrevoked, unexpired) identity. The hold does not
refuse an otherwise valid same-lineage Authenticate. The channel is held in
one of two ways:

- **Held until CheckOut, release or retirement.** The channel's device
  enrolment is not checked out and is enabled, or its live identity's lineage
  has already completed a TokenUpdate on this channel. That covers an
  enrolment disabled because its push token was reported dead, and a SCEP
  renewal that has Authenticated but not yet sent TokenUpdate.
- **Held for 15 minutes.** The live identity's lineage has Authenticated but
  never completed a TokenUpdate on this channel: a new device mid-install
  (there is no enrolment yet), or a profile installed after CheckOut or an
  Owner release. The hold lasts 15 minutes from that identity's SCEP issuance
  (the profile challenge lifetime), so a foreign identity cannot displace a
  device mid-install. Retries do not extend it, because it is measured from
  issuance by the database clock, and a device that never sends TokenUpdate
  frees the channel when it passes.

There is no hold on a channel with no live identity, a checked-out enrolment
or an elapsed 15-minute hold. The return rules still apply. A refusal before the first TokenUpdate, when there
is no enrolment, is audited against the device channel rather than an
enrolment. The audit row's `subjectKind` says which: `enrolment` when its
subject is the held enrolment's id, `device-channel` otherwise. The refused identity is not revoked: once the hold ends
(CheckOut, a release, retirement or the 15 minutes passing) it may
retry under the return rules above.

### When a fresh profile is refused

The 15-minute hold can also refuse a genuine device. If a device's install
fails after Authenticate (its first TokenUpdate never arrives) and a second,
freshly issued profile is installed on it within 15 minutes, the second
profile is a different lineage and is refused. The device sees its profile
installation fail because the server refused its Authenticate. The server does
not revoke that second profile's identity, so a device that kept it can
Authenticate once the hold ends. Installing the same profile file again still
cannot work, because its SCEP challenge is single use.

To recover, wait until the hold has passed, then issue and install a new
profile. Under **Devices > Add devices > No Apple Business account**, the manual profile form can show the timed
hold for your last browser-issued profile if its recorded refusal still
matches the held channel. Refresh before retrying. No time shown does not
mean that the channel is open: a hold can require CheckOut or release.
The MDM enrolment detail page shows the hold under **Re-enrolment hold**:
**Held until** a time for the 15-minute hold, **Held** for a hold that lasts
until CheckOut, release or retirement, and **None** when no hold applies. A first enrolment has no enrolment page yet; its hold
always ends 15 minutes after its profile was issued. Reach a held enrolment
after CheckOut through the enrolments list's **Disabled** state filter. The
same state is the `channelHold` field of `GET /api/v1/mdm/enrolments/{id}`
(`open`, `held`, or `awaiting-token-update` with `heldUntil`; null for a
retired enrolment). An Owner release of the enrolment ends either hold at once.
A first enrolment's hold has no enrolment to release. When the manual profile form shows
the retry time for your last profile, an Owner can choose **End hold now**
there (`POST /api/v1/mdm/enrolment-hold-ends`, naming that profile's
issuance). It revokes the identities whose install holds the channel without
ever sending TokenUpdate, is audited as `mdm.enrolment.first-hold-ended`, and
lets a freshly issued profile enrol the device at once. Like release, it needs
the Owner role on a current session and no step-up.

For an eligible Mac, iPhone or iPad, choose **Remove management** on its enrolment
detail. An Owner or Admin with the device action permission confirms their
sign-in in place. An authorised full-access Owner agent credential can submit
`RemoveManagement` on the enrolment's remote-operations route without browser
confirmation; scoped tokens cannot. The audited request
removes this instance's enrolment profile without erasing the device. A queued
or acknowledged command does not prove removal. Use **Refresh enrolment** to see
whether the device sent CheckOut. A confirmed CheckOut allows a new profile to enrol
the device without release. An offline device can pick up the queued command until
it expires. An Automated Device Enrolment profile marked non-removable cannot use
this action.

When the device cannot send CheckOut (a profile removed while offline, an erased
Mac), the Owner first releases the
channel with `POST /api/v1/mdm/enrolment-channel-releases`. Release checks
out and disables the channel's enrolments, is audited as `mdm.enrolment.channel-released`, and
writes no tombstone, unlike retirement. ADE channels are not released this way.
An identity refused before the release was not revoked, so it may Authenticate
after the release if it meets the return rules.

A retired device can also come back under the same rules. When it enrols again from a freshly issued
profile (not an Automated Device Enrolment profile), its Authenticate reinstates
the channel and the device reappears on its existing enrolment record. The
retirement receipt stays as history, and every identity and profile lineage that
retirement covered stays denied: those identities are revoked at that moment.
The returned enrolment can be retired again, with its own receipt.

The console offers the release without devtools. Open the device record from
**Devices > All devices**, or choose **MDM-only enrolments** from the **All devices** menu and open the enrolment. The MDM record shows **Release for
re-enrolment** and **Retire** to a session holding `identity.manage`. Each opens a
confirmation that names the enrolment, the channel it affects and what is not
undone. The server requires a current Owner session from the configured identity
provider. The page refuses a release of a retired, checked-out or active ADE
enrolment up front; the server's opaque conflict (retired, already checked out, ADE, or changed
underneath) is reported with those reasons. An answer that does not settle
whether the server applied the request (a lost connection, an unreadable
response or a server error) is reported as an unknown outcome: use **Refresh
enrolment** to check, then retry from the same confirmation, which sends the
same request and is applied only once. After a success, keyboard focus moves to
the result notice.

On a linked Mac, retirement or release can end the verified connection before the reply arrives. If the outcome is unknown and the MDM record is no longer shown, choose **Check receipt** on the device record. This checks the original request without starting a new retirement or release. If the receipt cannot be recovered, check the current enrolment before taking another action.

API callers can recover a committed retirement or release receipt by repeating the request with the same enrolment, actor and `Idempotency-Key` and setting `receiptOnly` to `true`. If no matching request committed, the server returns 409 without changing the enrolment. See the [MDM API reference](api/reference/mdm.md) for the routes and authorisation.

The enrolments list opens on the active enrolments. Its **Enrolment state**
filter reaches the others: Disabled, Checked out, Retired, or All states. Each
choice is also the `state` query parameter of `GET /api/v1/mdm/enrolments`, a
closed set (`active`, `disabled`, `checked-out`, `retired`, `all`) where each
value other than `all` is the state a listed enrolment reports, so a retired
enrolment appears only under Retired and All states even if it is also checked
out. An absent parameter is `active`, and any other value is a 400. The list
includes enrolments with a suggested agent link. It excludes device channels
with a confirmed agent link and all user channels. The choice is kept in
the console address (`?state=`), so following an enrolment and going back keeps
the filter.

Automatic replacement uses the installed profile lineage, never a release.
It needs the original profile shape, which the served OTA and ADE issuers now
save without its challenge. For an older enrolment, an operator can run
`brewmdmd mdm-restore-renewal-profile /absolute/original.mobileconfig` against
its instance using the exact signed file from enrolment. The command verifies
that the archive belongs to the active enrolment and saves only the template.
It does not enqueue a command or send anything to a device. The usual renewal
window still applies.

Keep the archive private, even when its challenge has expired. ProfileList
reports identifiers, not the URLs and other immutable MDM settings, so it is
not a substitute for the signed file. A device that sends its own SCEP renewal
request does not need the archive. The successor can only replace the signer
on the same active enrolment. Issuance alone does not switch the signer or reset
management, including the user channel on a Mac. The enrolment detail shows
identity expiry and renewal state, and the existing certificate alarm warns
even without device inventory.

## Topic gate

The generator extracts the topic at generation time from the live push
certificate's subject UID and requires the `com.apple.mgmt.` prefix. There is
no topic field, default, sample, or placeholder in runtime configuration. Until
the issued push certificate supplies that topic, only fixture-backed unit tests
may generate a profile.
