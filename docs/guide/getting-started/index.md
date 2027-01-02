---
description: The path from a new BrewMDM install to a managed fleet, in order, with the check that tells you each stage worked and the page that holds the detail.
kind: guide
reader: operator
---

# From install to a managed fleet

This page puts the work of an administrator in order, from a new server to Linux machines, Macs, iPhones and iPads that are enrolled, configured and reporting back. Each stage names the check that shows it worked and links the page that holds the steps. It does not repeat them.

BrewMDM is pre-release. A single server node is the default, and you can [run more than one](../self-hosting/high-availability.md). Read [what you run and what Apple provides](../self-hosting/what-apple-provides.md) first if you want to know which stages need material that Apple issues to you.

In the console, **Help** links to documentation and the API reference. On
supported pages it also links to a guide or troubleshooting page for the current task.

For a Linux-only fleet, follow stages 1 to 3 and then [enrol a Linux machine](#enrol-a-linux-machine). Skip stages 4 and 6. You need no Apple account or push certificate. On **Home**, an empty fleet still shows Apple setup. After a Linux agent joins, **Home** leaves out the missing certificate step while the fleet has only Linux devices.

On **Home**, the **Needs attention** panel links to pending software requests and automatic remediation halted by a failure when your permissions allow those reads. Counts can be lower bounds when a list has more pages or a read fails. A manual remediation pause is not a failure halt.

Findings on **Home** link to the relevant evidence when it is available. **Lifecycle history** links to retired devices, revoked agents and previous triage, including inactive records. Expand **Device counts, package details and observation sources** for the detailed breakdowns. In **Daily trends**, each row has its own scale; grey marks show missing days and amber marks show unknown counts. Expand **Daily counts and source times** for the table.

## Find a task in the console

Choose a section, then a task. For **Software > Catalogue > Signed packages**,
choose **Software**, select the arrow beside **Catalogue** and choose **Signed packages**.
Use the arrow beside **Add devices** for **Automated**, or beside **All devices** for **MDM-only enrolments**.
On a small screen, select the current page name to open the list of destinations. You see only the pages your role can open.
If you cannot open the first page of a task, the menu names the first page you can open.

| To do this | Open |
| --- | --- |
| Review fleet health | **Home** |
| Find a device or start enrolment | **Devices > All devices** or **Devices > Add devices** |
| Edit a profile or run a script | **Configuration > Profiles and declarations** or **Configuration > Scripts and checks** |
| Review software requests | **Software > Requests** |
| Check vulnerable packages or operating system updates | **Security > Vulnerabilities** or **Security > OS updates** |
| Investigate failures or check who made a change | **Activity > Failed operations** or **Activity > Audit log** |
| Renew the Apple push certificate or check an agent rollout | **Settings > Push certificate** or **Settings > Agent releases** |

To see who has a device, open **Devices > People**. To manage access to the console,
open **Settings > People and roles**.

Use **Search** or Ctrl-K to find devices, pages and settings. To start an MDM action, enter an action such as `lock` or `restart` followed by a device name, then select an eligible device and review the confirmation. Search also accepts `erase`, `wipe`, `retire` and `sync`. The action is not sent by selecting the search result. If results are incomplete, load more or retry the search before assuming a device is absent. Available actions depend on your permissions and the enrolment.

For page and settings search, the first result stays selected as later matches arrive. If that
result is no longer available, choose another result before pressing Enter.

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

For a first run on one computer, [try the published server image with Docker Compose](../self-hosting/compose.md). That lab takes you through the first Owner sign-in in stage 3. If you plan to enrol Linux machines, [enable Linux enrolment](../self-hosting/compose.md#enable-linux-enrolment) before you start the server.

For a retained installation, run the [published container image](../../release-images.md) with your own PostgreSQL and TLS edge. There is no packaged server installer yet.

Follow the [order of operations in first start](../self-hosting/first-start.md#order-of-operations). It takes you through the keys, the identity provider client, the database, the SCEP hierarchy for Apple MDM, the TLS edge, the offline configuration check and the first start.

- The first start decides the public origin, the device origin, the sign-in trust binding and the first Owner for that database. [What the first start decides](../self-hosting/first-start.md#what-the-first-start-decides) lists them.
- Run `brewmdmd recovery-check --config-only` with the environment the server will use before you start it. It finds a malformed key without starting the server.
- Check the [health probes](../../monitoring.md#health-probes) after the start. A listening process is not a ready service.
- If the server does not start, use [server start and health](../troubleshooting/server-start-and-health.md).

## 3. Sign in and give people roles

Sign in through the real HTTPS edge as the first Owner, using the [first Owner sign-in runbook](../../runbooks/first-owner-bootstrap.md). Confirm the first-Owner grant in the audit log, then remove `BREWMDM_OIDC_FIRST_OWNER_EMAIL`.

Then decide how everyone else gets access:

- Assign roles in **Settings > People and roles**, or use [directory group mappings](../identity/console-access.md#scim-provisions-people-and-groups) in **Settings > People and roles > Authentication**.
- Keep the emergency Owner for emergencies. It is not a fallback for an identity provider outage.
- Give automation its own credential. See [give automation a separate credential](../identity/console-access.md#give-automation-a-separate-credential).

[Console identity and access](../identity/console-access.md) explains what each role can do and which actions ask you to confirm again in place.

## 4. Connect Apple

For a Linux-only fleet, go straight to [enrolling a Linux machine](#enrol-a-linux-machine).

Apple push, device identity and Automated Device Enrolment (ADE) use separate credentials. Setting up one does not set up the others.

1. As an Owner, open **Settings > Push certificate**. See [set up Apple push](../apple-mdm-onboarding/index.md#set-up-apple-push). Check the expiry shown in the console after you save it. For a Mac you have in hand, [enrol the Mac](#5-enrol-a-test-device) with a manual profile without an ADE token or an Apple Business device sync.
2. If you enrol organisation-owned devices through Apple Business, import the ADE token with **Manage ADE token** on **Devices > Add devices > Automated**. See [Automated Device Enrolment](../apple-mdm-onboarding/index.md#automated-device-enrolment-what-the-console-can-do). Saving a token is not evidence that a device has synced or enrolled, so check that the next full sync succeeds.
3. To read your organisation’s devices from Apple Business, give the server your [Apple Business API account and key](../self-hosting/apple.md#apple-business-api-account).
4. If you deliver apps and books, set them up in **Settings > Setup > Set up Apps and Books**. This is optional. See [Apps and Books](../software-delivery/index.md#apps-and-books).

Put the renewals in your calendar now. The [renewal calendar](../self-hosting/renewal-calendar.md) lists what expires and how you are warned.

## 5. Enrol a test device

Enrol one device before you enrol the fleet. For Apple MDM, only a real device proves the device origin, the signing chain and the push path together.

Open **Devices > Add devices**. Under **What are you adding?**, choose the situation that
fits the device. For an Apple device, choose its platform next. See
[Choose an enrolment method](../apple-mdm-onboarding/index.md#choose-an-enrolment-method)
for the Apple requirements.

| Choose | What happens next |
| --- | --- |
| **Bought through Apple or a reseller** | Set up automated enrolment for a Mac, iPhone or iPad assigned in Apple Business. |
| **Already in use** | For a Mac, open the [sign-in page](../apple-mdm-onboarding/index.md#let-people-enrol-their-own-mac) or choose **Enrol directly with a Managed Apple Account**. For an iPhone or iPad, follow [account-driven enrolment](../apple-mdm-onboarding/index.md#account-driven-enrolment). |
| **No Apple Business account** | Download a manual MDM profile for a Mac, iPhone or iPad, Apple TV or Apple Vision. |
| **Linux** | [Enrol a Linux machine](#enrol-a-linux-machine) with the agent. |

Agent enrolment and Apple MDM enrolment are separate. Installing or approving the agent does not enrol the Mac in Apple MDM, and installing an MDM profile does not enrol the agent. If a Mac needs Homebrew management, enrol it in both. For the agent, follow [enrol and approve a device](../../local-control-plane.md#3-enrol-and-approve-a-device).

Check the device in **Devices > All devices**. Retired agent records are excluded from the default list; open **Filters** and select **Retired only** to find them. An ADE device marked pending is only an assignment. The **Overview** tab of an enrolled Mac lists four [setup tasks](../../local-control-plane.md#setup-tasks-on-the-device-record): enrolment, agent, first policy and required software. Each reads from current evidence, so reopen the record to see progress. If the device does not appear, use [devices and enrolment](../troubleshooting/devices-and-enrolment.md).

### Enrol a Linux machine

For Linux, skip the Apple setup in stage 4. Before you open the enrolment page:

- Configure the [enrolment lookup key and version](../../operator-guide.md#pre-authorised-enrolment-custody) on the server. For the [Compose lab](../self-hosting/compose.md#enable-linux-enrolment), set both in the private environment file and pass both to the service.
- Open **Devices > Groups**. If you have no target group, choose **New group**, enter a **Group name**, keep the static group empty and choose **Create group**. Close the panel.
- Use a physical machine or a virtual machine with systemd. The device key signer needs Linux 6.5 or later, Landlock, control groups v2 and a state directory on ext4, XFS or btrfs. It cannot run in a container.
- To see inventory, prepare Homebrew in `/home/linuxbrew/.linuxbrew` with a working runtime and readable formula metadata. The agent package does not install it. A machine can enrol without Homebrew but its first report can fail.

Then install and enrol the agent:

1. Open **Devices > Add devices > Linux** and follow the release link. Check for all four packages, `SHA256SUMS` and the package attestations. The filenames use the release number without the leading `v` in place of `VERSION`. Ubuntu 24.04 and 26.04 use `brewmdm_VERSION_amd64.deb` or `brewmdm_VERSION_arm64.deb`. Fedora 44 uses `brewmdm-VERSION-1.x86_64.rpm` or `brewmdm-VERSION-1.aarch64.rpm`.
2. Back in the console, choose your **Distribution**. For **Agent address**, enter the [address bound to agents](../../operator-guide.md#separate-agent-and-console-origins). In the Compose lab, use the console HTTPS origin. Use a lower-case host name, include any non-default port and omit the trailing slash. Check that the machine trusts the certificate. Run `timedatectl status` on the machine and check that its UTC clock is synchronised with the server before you request a token. A slow clock can make a valid certificate or enrolment challenge appear too new.
3. Choose **Copy commands**. Run the block in Bash as an ordinary user with sudo, curl, systemd and a signed-in GitHub CLI. It selects the local architecture, checks the checksum and verifies that the release workflow built the package before installing it. Stop on any error. Keep RPM signature checks enabled. Use Fedora only where the local policy accepts the unsigned RPM.
4. Leave the hidden prompt open on the machine. In the console, select the target group. Someone with permission to approve device enrolments chooses **Issue Linux token**. This authorises one machine for one hour. Choose **Copy token** and paste only into the prompt. Clear the clipboard afterwards. Keep the page open until the machine joins.
5. Choose **Check status**. While waiting, let the agent finish. **Token used** means the server accepted the token. Enrolment can still fail after this point. Check the host name and Linux platform in **Devices > All devices**, then open the device to check its inventory. On the machine, `sudo brewmdm status` checks the stored enrolment. If inventory is missing, check `sudo systemctl status brewmdm-report.service`. The `brewmdm` account needs read access to Homebrew.

| What you see | What to do |
| --- | --- |
| The token expired, was revoked or was lost | Match the authorisation ID in **Devices > Add devices > Pre-authorisations**. Check the expiry time even if the row still says active. Revoke an unused token before replacing it. Check All devices before retrying a used token. |
| The token was used but the machine is missing | Run `sudo brewmdm status` and check **All devices** again. If the server ended enrolment, check the clocks before trying again. If neither side has an enrolment, issue a fresh token. |
| The machine already has an enrolment | Run `sudo brewmdm status`. Reinstalling the package preserves the identity. A second enrolment cannot replace it. |
| The machine is leaving the fleet | In **All devices**, select only that machine, choose **Retire**, check the name and device ID, then choose **Retire exact selection**. Open **Filters** and select **Retired only** to find the record. **Actions > Revoke device** on the record ends access without marking the machine retired. Both leave local status showing the stored enrolment. |
| The operating system was reinstalled and the key was lost | Retire the old device, then issue a new token. Expect a new device record even if the host name is unchanged. For a damaged binding, follow [Start again](https://github.com/m7kni/brewmdm-linux-agent/blob/main/docs/enrol.md#start-again) in the Linux agent guide **Enrol a Linux machine**. Never clone an enrolled identity. |

#### Remove the Linux agent

Retire the machine in the console first. Then run `sudo systemctl stop brewmdm.service` on the machine. On Ubuntu, choose either `sudo apt remove brewmdm` or `sudo apt purge brewmdm`. On Fedora, run `sudo dnf remove brewmdm`. Finish with `sudo systemctl daemon-reload`.

Even an Ubuntu purge leaves the service account, enrolment files and any local service overrides in place. Protect the stored identity. Reinstalling the package does not create a new identity.

## 6. Configure devices

For Linux, continue to stage 7. For Apple MDM, build or import profiles in **Configuration > Profiles and declarations**. A profile you saved says what you configured. It does not say what the device can receive or has reported, so keep the three questions apart:

1. What did you configure?
2. What can this enrolment receive?
3. What has the device reported?

[Apple profiles, declarations and OS updates](../apple-configuration/index.md) covers profiles, [declarations](../apple-configuration/index.md#declarations-configured-is-not-active) and [OS updates](../apple-configuration/index.md#os-updates-settings-deadlines-and-currency-are-separate). Apply a change to the test device first and look for a new observation from the device. A saved setting or an acknowledged command is not proof that the device applied it.

## 7. Deliver software and set Homebrew policy

For Linux, start with the **Software** tab on the device. A live agent session that supports changes lets you [change one formula on one device](../homebrew-management/index.md#change-one-formula-on-linux).

For Apple devices, [choose a software delivery path](../software-delivery/index.md) to decide a request, assign a signed package or install an App Store app on a device or group. Check the device's inventory after delivery.

For Macs with the agent, [manage Homebrew on Macs and Linux devices](../homebrew-management/index.md) explains how admission policy, Brewfiles, version locks and mirrors differ. Start in **Software > Rules** with the policy you want, then check what the device reports. A policy that is saved but not yet evaluated on the device is not a compliant device. [Homebrew policy enforcement](../../homebrew-policy-enforcement.md) defines the states.

## 8. Watch the fleet

Start on **Home**. Open a finding to see the affected devices or the page where you can resolve it.
Use **Snooze** when you intend to check again on a particular date. This hides the item for you in
this browser. It can return sooner if the problem gets worse.

For **Emergency sign-in** or **Emergency privilege elevation**, choose **Review event** and
check the actor and time. Only an Owner can choose **Acknowledge this event** in its audit
details. That records the review and leaves the event in the audit log. Review and acknowledge
each event separately. Snoozing other work cannot dismiss emergency access.

For Linux, check **Last seen** and the latest inventory on the device record. On Ubuntu 24.04, you can also [check reported security updates](../fleet-assurance/index.md#check-ubuntu-security-updates). Apple MDM posture checks and declarations do not apply.

Use **Security > Compliance** to find the devices that need attention. A posture verdict, a Homebrew policy deviation and declaration drift answer different questions about one device. **Unknown** means the evidence does not support a verdict, and **Stale** means it is too old. Neither is a pass.

- [Find the devices behind a compliance result](../fleet-assurance/index.md#find-the-devices-behind-a-compliance-result).
- [Route alerts and check delivery](../fleet-assurance/index.md#route-alerts-and-check-delivery) under **Settings > All settings > Notifications**.
- [Find and export audit events](../fleet-assurance/index.md#find-and-export-audit-events) to see who changed what.
- [Monitoring](../../monitoring.md) for OpenTelemetry export and the health probes.

A report or an alert does not change the device.

## 9. Keep it running

For the disposable Compose lab, [back up, restore, upgrade and remove the lab](../self-hosting/compose-recovery.md).

- Follow the [renewal calendar](../self-hosting/renewal-calendar.md). If you use Apple MDM, renew the push certificate and any ADE token before they expire. The [ADE token renewal runbook](../../runbooks/ade-token-renewal.md) covers the token.
- Take a coherent backup of the database, stored files and key material, and rehearse a restore on a copy before you need one. See [upgrade, back up and restore](../self-hosting/upgrade-backup-restore.md). A database dump alone cannot recover the instance, because it holds sealed data and not the keys that open it.
- Upgrade by moving forward, on a rehearsed copy first. Reverting only the image is not a rollback once the database has moved past the old image's chain.
- Check [maintenance health](../../runbooks/maintenance-health.md) when background work looks overdue.
- When something fails, start from what you can see in [troubleshooting by symptom](../troubleshooting/index.md).

## Where to go next

- [BrewMDM capabilities compared](../capabilities/index.md) sets out what BrewMDM does by capability.
- The [operator guide](../../operator-guide.md) holds the configuration reference and links to the detail behind each stage.
