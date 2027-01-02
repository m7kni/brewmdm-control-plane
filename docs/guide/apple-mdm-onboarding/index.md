---
kind: guide
reader: operator
---

# Apple MDM onboarding

Set up the Apple push certificate before issuing enrolment profiles. Then choose
how each device joins management. Apple push, device identity and Automated
Device Enrolment (ADE) use different credentials. Setting up one does not set up
the others.

If another service manages your devices today, see
[Move devices to BrewMDM from another MDM](moving-from-another-mdm.md).

## Set up Apple push

Apple MDM must already be configured on the server before you can use the
push certificate setup in the console. Confirm that the instance has a verified
customer record if you use the default signing service.

1. As an Owner, open **Settings > Push certificate**.
2. Select **Create signing request**, then **Download signed request**. The
   private key stays in the control plane. If signing fails after BrewMDM saves
   the request, correct the fault and select **Recover pending request**.
3. Select **Open the Apple Push Certificates Portal**. Sign in with the Managed
   Apple Account you will use for renewals. Upload the signed request and
   download the certificate.
4. Back in BrewMDM, enter an **Apple Account hint** and choose the file under
   **Returned certificate**. Select **Save push certificate**. Check that
   BrewMDM confirms it saved both the certificate and the hint.

See [push certificate onboarding](../../mdm-push-onboarding.md)
for the custody and recovery details.

Renew the existing certificate in Apple's portal with the same Managed Apple
Account. The account hint is a reminder, not proof of which account you used.
The certificate's push topic is what ties it to enrolled devices: a certificate
with a different topic cannot wake them, and BrewMDM refuses it. Refresh the
certificate status after saving and check the expiry shown in the console. If a
command is still waiting, [read push and command evidence separately](../troubleshooting/devices-and-enrolment.md#an-apple-mdm-command-is-still-waiting).

### Which certificate do I need?

| Certificate | What it does |
| --- | --- |
| Apple Push Notification service (APNs) | Lets BrewMDM wake enrolled devices so they contact the server for work. |
| [MDM enrolment identity](../../mdm-scep-bootstrap.md) | Lets the device authenticate its signed MDM messages. The instance's built-in SCEP issuer signs it by default. [A CA you already run](../self-hosting/external-enrolment-ca.md) can sign it instead. See [ACME device attestation](../../mdm-enrolment-profile.md#acme-device-attestation) for hardware requirements and lab qualification. |
| [Service identity](../../mdm-service-certificates.md) | Lets a managed device authenticate to a service such as Wi-Fi or VPN. The device requests it from the selected built-in or external SCEP or ACME issuer. It does not enrol the device. |

The ADE server token is not a certificate. It lets BrewMDM talk to Apple
Business about the devices assigned to its MDM server.

## Choose an enrolment method

Open **Devices > Add devices**. [Choose the device’s situation](../getting-started/index.md#5-enrol-a-test-device),
then its platform. To invite someone directly, open [Enrolment links](#send-an-enrolment-link)
on the same page.

- **Manual MDM profile** is available for Mac, iPhone or iPad, Apple TV and Apple Vision.
  As an Owner, download the profile for the chosen platform. Confirm your
  identity if prompted. On a Mac, open the profile in System Settings.
  On an iPhone or iPad, install it in Settings. Treat the download as a short-lived credential
  for one device, not a reusable installer. If a new profile is refused on a
  previously enrolled device, check [the re-enrolment hold](../../mdm-enrolment-profile.md#re-enrolment-and-channel-binding)
  before issuing another profile.
- **Sign-in page** lets eligible people [enrol their own Mac](#let-people-enrol-their-own-mac).
- **Automated** is for organisation-owned Macs, iPhones and iPads assigned to
  the MDM server in Apple Business. It joins the device during Setup Assistant
  rather than by a manual download. It requires a working ADE connection and
  an assignment to an enrolment profile.
  If your enrolment profile skips Location Services, an iPhone or iPad without
  a cellular connection keeps its factory time zone. Set
  [a default time zone](../../operator-guide.md#set-a-default-time-zone-for-iphones-and-ipads)
  in **Settings > All settings > Features** to correct it at each enrolment.
- **Agent** enrolment is a separate Mac management channel. Installing or
  approving the agent does not enrol the Mac in Apple MDM, and installing an
  MDM profile does not enrol the agent. When the
  [enrolment page](#let-people-enrol-their-own-mac) offers it, the Mac agent
  installer appears at `/enrol` after sign-in. To enrol it on managed Macs
  without approving each one, use
  [automatic agent rollout](#automatic-agent-rollout).
- **Account-driven enrolment** is available for Mac and iPhone or iPad, and
  starts in the Apple device's settings. The person signs in with a Managed
  Apple Account. Choose the method for each family before advertising
  discovery.

## Match an agent to an enrolled Mac

If you enrolled the agent and the MDM profile separately, BrewMDM may suggest
a link. An Owner or Admin with access to the whole fleet can open **Devices >
All devices > More actions > Review suggested device links** and select the Mac. Compare the serial number,
model, macOS version and dates on both records.

- If the records belong to the same Mac, choose **Confirm this link** beside
  the matching agent. Check for **Link confirmed.**
- If none of the agents belongs to the Mac, choose **Not the same Mac**.
  Check for **Link rejected.**
- If you cannot tell, leave the suggestion open. Group profiles and scripts
  cannot reach the Mac through an unconfirmed link.

## Automatic agent rollout

Automatic agent rollout installs and enrols the BrewMDM agent on supervised
Macs that are already enrolled in MDM. It is a setting of a device group and is
off until an Owner turns it on. A Mac outside every such group is not sent the
agent packages.

1. Create a static group for the new agent devices. No secret may be delivered
   to it.
2. Open **Devices > Groups** and the group that holds the Macs. Under
   **Automatic agent rollout**, choose the group from step 1 and turn it on.
3. Follow each Mac under **Automatic enrolments** on the same page.

The server needs the [pre-authorised enrolment key](../../operator-guide.md#pre-authorised-enrolment-custody).
It sends each Mac an enrolment token that works for one device for up to
60 minutes. The Mac's managed preferences hold it until it is used or
replaced, and software on that Mac can read it. If an enrolment fails, the
server tries up to three times. An Owner can then select **Try again**. A
token that lapses unused, for example while a Mac is updating, does not count:
the server keeps trying, once a day after the third.

An agent that is already waiting for a person to approve it may not use the
token. This is usual when the Mac has a local configuration file,
`/private/etc/brewmdm/enrollment.v1.json`, which takes priority over the
profile. **Automatic enrolments** says so when a waiting request names that
Mac's serial number or device name. Either remove the file from the Mac and
restart it, or approve the waiting request. An agent approved that way does
not join the chosen group automatically.

The server sends a token only to a Mac that reports the agent installed. While
a Mac in the group has no agent record and reports no agent, the server asks
for its installed apps every five minutes. An agent installed by hand is then
enrolled within a few minutes, with no manual refresh.

The token is accepted only from an agent that reports the serial number and
hardware UUID of the Mac it was sent to. An agent too old to report them
cannot enrol this way. An agent enrolled this way needs no Owner to confirm
which Mac it runs on before it gets trusted taps and group version locks. If
two agents use one token, the page shows it and neither gets them.

An active agent with a confirmed link or a previous automatic enrolment
prevents a second enrolment. A reported serial number alone does not stop
rollout. After retiring an automatically enrolled agent, an Owner must
select **Try again** to replace it.

Turning the setting off stops agent installs and new enrolments for that group.
Agents that are already enrolled stay enrolled. A retained agent enrolment
record can prevent deletion of the target group; see
[Delete a group](../../device-administration.md#delete-a-group).

## Account-driven enrolment

Use **Settings > All settings > Features > Account-driven enrolment** to choose separately
for Mac, iPhone and iPad. **User Enrolment** is the default for personal
devices. Apple limits inventory to the managed context and identifies the
enrolment by EnrollmentID. **Device Enrolment** is for organisation devices
outside ADE. It supervises a Mac. It does not confer supervision on an iPhone
or iPad. Choose **Off** to withdraw new offers for that family. Changing the
offer leaves existing enrolments in place. Shared iPad is excluded.

1. Federate the account domain with the same directory used for BrewMDM
   sign-in. Provision the user with SCIM. Their active directory user name
   must match the Managed Apple Account and link to their active OIDC
   identity. BrewMDM approves that match automatically and audits approval,
   refusal and profile issuance. Account-driven enrolment ignores the
   enrolment page's directory group limit.
2. Register the HTTPS device origin followed by
   `/mdm/v1/account-driven/employee/callback` on the existing OIDC client.
   Allow GET for discovery, the authentication start and callback, and POST
   for `/mdm/v1/account-driven/enrol`. Exclude these requests from caches
   and logs, including queries, start references, headers and redirects.
3. Serve `/.well-known/com.apple.remotemanagement` on the account domain
   or forward it to that path on the device origin. Preserve the query
   when families have different modes. Check each `model-family` value
   (`Mac`, `iPhone`, `iPad`). Expect one server with the device origin's
   enrolment URL and version `mdm-byod` or `mdm-adde`. Without a family,
   discovery offers a service only if all offered modes agree.
4. On a Mac open **System Settings > General > Device Management**. On an
   iPhone or iPad open **Settings > General > VPN & Device Management**.
   Choose **Sign In to Work or School Account** and follow the prompts.
   Confirm that the device checks in and appears under its own enrolment.

If the account is refused, check the OIDC link, directory status and user
name. An expired or spent grant requires starting again on the device.
The enrolment exchange does not create a console account or session.

## Send an enrolment link

Use this for a Mac, iPhone or iPad. You need `mdm.enrolment-links.manage`,
included in the Owner and Admin roles.

1. Open **Devices > Add devices > Enrolment links**. Choose **Platform**
   and set **Expiry** to a preset or a custom date and time within the next
   30 days. The default is 24 hours. The 30-day preset expires 60 seconds
   short of 30 days to allow for clock differences.
2. Set **Download limit** to 1 for one download. Leaving it blank allows
   unlimited downloads until expiry. Each issued profile uses one download,
   even if the person never installs it.
3. Select **Require work account sign-in** to apply the enrolment page's
   directory rules. It starts off. Without it, anyone with the link can
   download a profile while the link is valid.
4. Choose **Create enrolment link**, then scan the QR code or use **Copy link**
   or **Copy message**. Share it privately with the recipient. The console shows
   the address and QR code once.
5. Ask the person to open the link in Safari on the device, sign in if asked
   and choose **Download enrolment profile**. Install it promptly in Settings
   or System Settings. Confirm the enrolment in **Devices > All devices**.

Use **Refresh links** to check downloads and **Revoke** to stop further
downloads. Revocation leaves issued profiles valid until their own expiry.
For an attested identity, check [which methods use ACME](../../mdm-enrolment-profile.md#acme-device-attestation)
before sending a link.

## Let people enrol their own Mac

The Mac page offers device enrolment. For personal devices that need Apple
User Enrolment, see [account-driven enrolment](#account-driven-enrolment).

1. Under **Settings > All settings > Features > Enrolment page**, check **Let people enrol their
   own Mac**. It starts on. To restrict access, enter SCIM group IDs in
   **Limit the enrolment page to directory groups**. An active user must belong
   to at least one listed group. An empty list allows every active user.
2. Check the [portal routes](../self-hosting/network-and-tls.md#employee-enrolment-portal-routes)
   on the public origin. In **Devices > Add devices**, select **Already in use**,
   then **Mac**. Use **Copy address** to share the sign-in page, or **Open the Mac
   enrolment page** to visit it. If copying fails, copy the address shown manually.
   People sign in at `/enrol` with their work account. The separate **Enrolment links**
   action creates a time-limited profile download and carries the Mac selection into
   the link form.

On the Mac, use **Download enrolment profile** if offered. Open the download
and install it in **System Settings > General > Device Management**. Back on
the enrolment page, use **Check enrolment status**. The download alone is
not enrolment; wait for **Mac enrolment confirmed**.

If the agent package is missing but the profile is offered, continue with
Apple MDM. The agent download is separate and can be unavailable even when
the profile is available. When the agent and console use different origins,
the page does not supply agent downloads. Follow the administrator handoff
shown on the page. Verify agent enrolment separately if the Mac needs Homebrew
management.

## Automated Device Enrolment: what the console can do

For a configured ADE connection, the **Automated** list shows devices from the
last sync. A listed device is not necessarily enrolled: Apple Business
assignment and sync happen before the device checks in. In **All devices**,
**ADE pending** is still only an assignment. Look for an MDM enrolment there to
confirm the device joined.

An Owner can choose **Manage ADE token** in **Devices > Add devices > Automated**. Select **Create certificate**
and download the public certificate. The private key stays on the instance.
Upload the certificate to your service in Apple Business and download the server token.
Choose the `.p7m` file in BrewMDM and select **Check token**. Verify the service name,
ID, expiry and Apple Account, then select **Activate token**. Confirm your identity
in place if prompted.

For an operator-managed connection, use the
[host token custody instructions](../../operator-guide.md#ade-host-token-custody)
for importing an already decrypted token, and the
[ADE token renewal runbook](../../runbooks/ade-token-renewal.md) to renew the
existing connection. After renewal, check that the next full sync succeeds.
Saving a token is not evidence that the fleet has synced or that a device has
enrolled.

### Require web sign-in in Setup Assistant

1. Register the [Setup Assistant callback](../self-hosting/identity-provider.md#register-one-application-per-environment)
   with your identity provider. Allow GET on `/mdm/v1/ade/auth` and its
   callback on the device origin.
2. Open the automated enrolment profile. Under **Setup Assistant sign-in**,
   select **Require sign-in with the organisation’s identity provider**.
   This makes enrolment mandatory and turns off automatic advance.
   Keep this profile out of [Platform SSO](../../mdm-enrolment-profile.md#platform-sso-during-setup-assistant).
3. On a Mac profile that waits for settings, you can also select **Pre-fill
   the Mac account name** and prevent changes to it.
4. Assign the profile to the device. The person signs in during Setup
   Assistant. Check the device's enrolment after sign-in. This flow opens
   no console session.

### Release from Setup Assistant during a managed move

A device moving in from another MDM waits in Setup Assistant until what you
assigned to it is in place. BrewMDM releases it once each assigned app reports
that it is installed and managed under its assigned declaration, and every
other required declaration and profile is ready. It does not wait for the
timeout in that case. An app that is missing, still installing, failed or
reported under a different declaration holds the device until the
**Managed migration hold (minutes)** setting runs out. The release is then
recorded as incomplete.

Apple reports the declaration an app belongs to but not its revision, so
BrewMDM does not check the revision. If you change an assigned app while a
device waits, the device may release on the earlier revision, and the next
update brings the app to the current one.

### Mac Setup Assistant skip requests

When validating a Mac ADE profile, BrewMDM accepts `TapToSetup` (Quickly Set
Up Mac) for targets running macOS 15.4 or later, and `Keyboard` for targets
running macOS 15.0 or later. Neither pane is always skippable: each can appear
before the Mac retrieves its cloud configuration. A valid profile does not
mean the pane will be skipped.
