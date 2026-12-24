---
description: The path from a new BrewMDM install to a managed fleet, in order, with the check that tells you each stage worked and the page that holds the detail.
kind: guide
reader: operator
---

# From install to a managed fleet

This page puts the work of an administrator in order, from a new server to Linux machines, Macs, iPhones and iPads that are enrolled, configured and reporting back. Each stage names the check that shows it worked and links the page that holds the steps. It does not repeat them.

BrewMDM is pre-release. A single server node is the default, and you can [run more than one](../self-hosting/high-availability.md). Read [what you run and what Apple provides](../self-hosting/what-apple-provides.md) first if you want to know which stages need material that Apple issues to you.

For a Linux-only fleet, follow stages 1 to 3 and then [enrol a Linux machine](#enrol-a-linux-machine). Skip stages 4 and 6. You need no Apple account or push certificate. An empty Dashboard still lists Apple setup. After a Linux agent joins, the Dashboard leaves out the missing certificate step while the fleet has only Linux devices.

## The stages at a glance

| Stage | You have done it when | Detail |
| --- | --- | --- |
| 1. Plan | You know which origins, secrets and accounts you need. | [Self-host a BrewMDM server](../self-hosting/index.md) |
| 2. Install and first start | The health probes report ready and you can reach the console over HTTPS. | [First start](../self-hosting/first-start.md) |
| 3. Sign in and give people roles | The first Owner has signed in and the audit log shows the grant. | [Console identity and access](../identity/console-access.md) |
| 4. Connect Apple (Apple MDM only) | The push certificate is active. For automated enrolment, also check that the first sync succeeded. | [Apple MDM onboarding](../apple-mdm-onboarding/index.md) |
| 5. Enrol a test device | The device checks in and appears in **Devices > All devices**. | [Linux](#enrol-a-linux-machine) or [Apple devices](../apple-mdm-onboarding/index.md#choose-an-enrolment-method) |
| 6. Configure devices (Apple MDM only) | A profile or declaration shows as reported by the device, not only as configured. | [Apple profiles, declarations and OS updates](../apple-configuration/index.md) |
| 7. Deliver software and set Homebrew policy | You can see installed software and any policy results the device reports. | [Choose a software delivery path](../software-delivery/index.md) |
| 8. Watch the fleet | You can check when a device last reported and trace any compliance verdict to its evidence. | [Fleet compliance and alerts](../fleet-assurance/index.md) |
| 9. Keep it running | You have a backup you have restored on a copy, and you know what expires. | [Renewal calendar](../self-hosting/renewal-calendar.md) |

## 1. Plan

Decide the public origin, the device origin if you use one, and where each secret lives, before you start anything. The public origin cannot be changed for a database after the first start, so settle it now.

- Read the [requirements](../self-hosting/requirements.md) and the [credentials and tokens reference](../self-hosting/credentials-and-tokens.md). They list every key, certificate and token, how you obtain it, where the server reads it and how long it lasts.
- Check that you have an OpenID Connect identity provider. It is the only way into the console.
- For Apple MDM, check that you have an Apple account that can use the Apple Push Certificates Portal. Automated enrolment also needs an Apple Business Manager or Apple School Manager organisation.
- For Apple MDM, choose the push certificate signing route. [Apple setup](../self-hosting/apple.md) compares the two routes, and the [signing service contract](../self-hosting/signing-service.md) applies if you run your own.

## 2. Install and first start

There is no packaged installer yet. You run the [published container image](../../release-images.md) with your own PostgreSQL and TLS edge.

Follow the [order of operations in first start](../self-hosting/first-start.md#order-of-operations). It takes you through the keys, the identity provider client, the database, the SCEP hierarchy for Apple MDM, the TLS edge, the offline configuration check and the first start.

- The first start decides the public origin, the device origin, the sign-in trust binding and the first Owner for that database. [What the first start decides](../self-hosting/first-start.md#what-the-first-start-decides) lists them.
- Run `brewmdmd recovery-check --config-only` with the environment the server will use before you start it. It finds a malformed key without starting the server.
- Check the [health probes](../../monitoring.md#health-probes) after the start. A listening process is not a ready service.
- If the server does not start, use [server start and health](../troubleshooting/server-start-and-health.md).

## 3. Sign in and give people roles

Sign in through the real HTTPS edge as the first Owner, using the [first Owner sign-in runbook](../../runbooks/first-owner-bootstrap.md). Confirm the first-Owner grant in the audit log, then remove `BREWMDM_OIDC_FIRST_OWNER_EMAIL`.

Then decide how everyone else gets access:

- Assign a role in **People and roles**, or provision people and groups from your directory with SCIM and map a directory group to Admin, Operator or Auditor.
- Keep the emergency Owner for emergencies. It is not a fallback for an identity provider outage.
- Give automation its own credential. See [give automation a separate credential](../identity/console-access.md#give-automation-a-separate-credential).

[Console identity and access](../identity/console-access.md) explains what each role can do and which actions ask you to confirm again in place.

## 4. Connect Apple

For a Linux-only fleet, go straight to [enrolling a Linux machine](#enrol-a-linux-machine).

Apple push, device identity and Automated Device Enrolment (ADE) use separate credentials. Setting up one does not set up the others.

1. As an Owner, open **Settings > Setup** and choose **Set up push certificate**. See [set up Apple push](../apple-mdm-onboarding/index.md#set-up-apple-push). Check the expiry shown in the console after you save it. For a first Mac you have in hand, choose **Enrol a Mac manually**. You can [enrol the Mac](#5-enrol-a-test-device) without an ADE token or an Apple Business device sync.
2. If you enrol organisation-owned devices through Apple Business, import the ADE token with **Manage ADE token** on **Devices > Enrolment > Automated**. See [Automated Device Enrolment](../apple-mdm-onboarding/index.md#automated-device-enrolment-what-the-console-can-do). Saving a token is not evidence that a device has synced or enrolled, so check that the next full sync succeeds.
3. To read your organisation’s devices from Apple Business, give the server your [Apple Business API account and key](../self-hosting/apple.md#apple-business-api-account).
4. If you deliver apps and books, set them up in **Settings > Setup > Set up Apps and Books**. This is optional. See [Apps and Books](../software-delivery/index.md#apps-and-books).

Put the renewals in your calendar now. The [renewal calendar](../self-hosting/renewal-calendar.md) lists what expires and how you are warned.

## 5. Enrol a test device

Enrol one device before you enrol the fleet. For Apple MDM, only a real device proves the device origin, the signing chain and the push path together.

For [a Linux machine](#enrol-a-linux-machine), use the Linux agent. For Apple devices, open **Devices > Add a device** and choose the method that fits the device. [Choose an enrolment method](../apple-mdm-onboarding/index.md#choose-an-enrolment-method) explains each one:

| Method | Use it for |
| --- | --- |
| Manual MDM profile | A Mac, iPhone or iPad where someone can install the profile directly. |
| Automated | Organisation-owned devices assigned to your MDM server in Apple Business. |
| [Account-driven enrolment](../apple-mdm-onboarding/index.md#account-driven-enrolment) | Devices where the person signs in with a Managed Apple Account in Settings. |
| [Mac enrolment page](../apple-mdm-onboarding/index.md#let-people-enrol-their-own-mac) | People who enrol their own Mac without an Owner downloading a profile. |
| Agent | The BrewMDM agent on a Mac, as a separate channel for Homebrew management. |

Agent enrolment and Apple MDM enrolment are separate. Installing or approving the agent does not enrol the Mac in Apple MDM, and installing an MDM profile does not enrol the agent. If a Mac needs Homebrew management, enrol it in both. For the agent, follow [enrol and approve a device](../../local-control-plane.md#3-enrol-and-approve-a-device).

Check the device in **Devices > All devices**. An ADE device marked pending is only an assignment. The **Overview** tab of an enrolled Mac lists four [setup tasks](../../local-control-plane.md#setup-tasks-on-the-device-record): enrolment, agent, first policy and required software. Each reads from current evidence, so reopen the record to see progress. If the device does not appear, use [devices and enrolment](../troubleshooting/devices-and-enrolment.md).

### Enrol a Linux machine

For Linux, skip the Apple setup in step 4. The agent reports inventory. Installing it does not install Homebrew or apply policies.

1. Open **Devices > Add a device > Linux** and follow the release link. Check for all four packages, `SHA256SUMS` and the package attestations. The filenames use the release number without the leading `v` in place of `VERSION`. Ubuntu 24.04 and 26.04 use `brewmdm_VERSION_amd64.deb` or `brewmdm_VERSION_arm64.deb`. Fedora 44 uses `brewmdm-VERSION-1.x86_64.rpm` or `brewmdm-VERSION-1.aarch64.rpm`.
2. Back in the console, select the distribution. Enter the [address bound to agents](../../operator-guide.md#separate-agent-and-console-origins). Check the machine trusts its HTTPS certificate and its clock is synchronised.
3. Choose **Copy commands**. Run the block in Bash as an ordinary user with sudo, curl, systemd and a signed-in GitHub CLI. It selects the local architecture, checks the checksum and verifies that the release workflow built the package before installing it. Stop on any error. Keep RPM signature checks enabled. Use Fedora only where the local policy accepts the unsigned RPM.
4. At the hidden prompt, select a target group in the console. Create a static group in **Devices > Groups** first if needed. Someone with permission to approve device enrolments chooses **Issue Linux token**. This authorises one machine for one hour. Choose **Copy token** and paste only into the prompt. Clear the clipboard afterwards. Keep the page open until the machine joins.
5. Choose **Check status**. While waiting, let the agent finish. **Token used** means the server accepted the token. Check the host name and Linux platform in **Devices > All devices**, then open the device to check its inventory. A missing Homebrew installation can prevent the first report. Check `sudo systemctl status brewmdm-report.service` on the machine.

| What you see | What to do |
| --- | --- |
| The token expired, was revoked or was lost | Match the authorisation ID in **Devices > Add a device > Pre-authorisations**. Check the expiry time even if the row still says active. Revoke an unused token before replacing it. Check All devices before retrying a used token. |
| The machine already has an enrolment | Run `sudo brewmdm status`. Reinstalling the package preserves the identity. A second enrolment cannot replace it. |
| The machine is leaving the fleet | In **All devices**, select only that machine, choose **Retire**, check the name and device ID, then choose **Retire exact selection**. Use **Retired only** to find the record. **Actions > Revoke device** on the record ends access without marking the machine retired. Both leave local status showing the stored enrolment. |
| The operating system was reinstalled and the key was lost | Retire the old device, then issue a new token. Expect a new device record even if the host name is unchanged. For a damaged binding, follow **Start again** in the Linux agent guide **Enrol a Linux machine**. Never clone an enrolled identity. |

## 6. Configure devices

For Linux, continue to stage 7. For Apple MDM, build or import profiles in **Library > Configuration**. A profile you saved says what you configured. It does not say what the device can receive or has reported, so keep the three questions apart:

1. What did you configure?
2. What can this enrolment receive?
3. What has the device reported?

[Apple profiles, declarations and OS updates](../apple-configuration/index.md) covers profiles, [declarations](../apple-configuration/index.md#declarations-configured-is-not-active) and [OS updates](../apple-configuration/index.md#os-updates-settings-deadlines-and-currency-are-separate). Apply a change to the test device first and look for a new observation from the device. A saved setting or an acknowledged command is not proof that the device applied it.

## 7. Deliver software and set Homebrew policy

For Linux, start with the **Software** tab on the device. A live agent session that supports changes lets you [change one formula on one device](../homebrew-management/index.md#change-one-formula-on-linux).

For Apple devices, [choose a software delivery path](../software-delivery/index.md) to decide a request, assign a signed package or install an App Store app on a device or group. Check the device's inventory after delivery.

For Macs with the agent, [manage Homebrew on Macs and Linux devices](../homebrew-management/index.md) explains how admission policy, Brewfiles, version locks and mirrors differ. Start in **Software > Admission** with the policy you want, then check what the device reports. A policy that is saved but not yet evaluated on the device is not a compliant device. [Homebrew policy enforcement](../../homebrew-policy-enforcement.md) defines the states.

## 8. Watch the fleet

For Linux, check **Last seen** and the latest inventory on the device record. Apple MDM posture checks and declarations do not apply.

Use **Compliance** to find the devices that need attention. A posture verdict, a Homebrew policy deviation and declaration drift answer different questions about one device. **Unknown** means the evidence does not support a verdict, and **Stale** means it is too old. Neither is a pass.

- [Find the devices behind a compliance result](../fleet-assurance/index.md#find-the-devices-behind-a-compliance-result).
- [Route alerts and check delivery](../fleet-assurance/index.md#route-alerts-and-check-delivery) under **Settings > Notifications**.
- [Find and export audit events](../fleet-assurance/index.md#find-and-export-audit-events) to see who changed what.
- [Monitoring](../../monitoring.md) for OpenTelemetry export and the health probes.

A report or an alert does not change the device.

## 9. Keep it running

- Follow the [renewal calendar](../self-hosting/renewal-calendar.md). If you use Apple MDM, renew the push certificate and any ADE token before they expire. The [ADE token renewal runbook](../../runbooks/ade-token-renewal.md) covers the token.
- Take a coherent backup of the database, stored files and key material, and rehearse a restore on a copy before you need one. See [upgrade, back up and restore](../self-hosting/upgrade-backup-restore.md). A database dump alone cannot recover the instance, because it holds sealed data and not the keys that open it.
- Upgrade by moving forward, on a rehearsed copy first. Reverting only the image is not a rollback once the database has moved past the old image's chain.
- Check [maintenance health](../../runbooks/maintenance-health.md) when background work looks overdue.
- When something fails, start from what you can see in [troubleshooting by symptom](../troubleshooting/index.md).

## Where to go next

- [BrewMDM capabilities compared](../capabilities/index.md) sets out what BrewMDM does by capability.
- The [operator guide](../../operator-guide.md) holds the configuration reference and links to the detail behind each stage.
